from botocore.exceptions import ClientError

from cloudguard.collectors.base import BaseCollector
from cloudguard.models import CloudResource


class AWSCollector(BaseCollector):
    """Collect S3 bucket configurations from AWS."""

    PUBLIC_GROUPS = {
        "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": (
            "AuthenticatedUsers"
        ),
    }

    def __init__(self, s3_client=None):
        """Initialize the collector with an optional mockable S3 client."""

        if s3_client is None:
            import boto3

            s3_client = boto3.client("s3")

        self.s3_client = s3_client

    @staticmethod
    def _error_code(error: ClientError) -> str:
        """Extract the AWS error code from a ClientError."""

        return error.response.get("Error", {}).get("Code", "")

    def _get_bucket_region(self, bucket_name: str) -> str | None:
        """Retrieve a bucket's region using the HeadBucket response."""

        try:
            response = self.s3_client.head_bucket(Bucket=bucket_name)

        except ClientError as error:
            # S3 may return the bucket region even when access is denied.
            response = error.response

        metadata = response.get("ResponseMetadata", {})
        headers = metadata.get("HTTPHeaders", {})

        if not isinstance(headers, dict):
            return None

        region = headers.get("x-amz-bucket-region")

        if isinstance(region, str) and region.strip():
            return region.strip()

        return None

    def _get_public_access(self, bucket_name: str) -> bool | None:
        """Check whether the bucket policy allows public access."""

        try:
            response = self.s3_client.get_bucket_policy_status(Bucket=bucket_name)

            return response.get("PolicyStatus", {}).get("IsPublic")

        except ClientError as error:
            code = self._error_code(error)

            if code == "NoSuchBucketPolicy":
                return False

            if code in ("AccessDenied", "AllAccessDisabled"):
                return None

            raise

    def _get_public_acl_details(self, bucket_name: str) -> list[dict[str, str]] | None:
        """Retrieve details of broad-access grants on a bucket ACL."""

        try:
            response = self.s3_client.get_bucket_acl(Bucket=bucket_name)

            public_grants = []

            for grant in response.get("Grants", []):
                grantee = grant.get("Grantee", {})

                if grantee.get("Type") != "Group":
                    continue

                group_uri = grantee.get("URI")

                if group_uri not in self.PUBLIC_GROUPS:
                    continue

                public_grants.append(
                    {
                        "grantee": self.PUBLIC_GROUPS[group_uri],
                        "permission": grant.get("Permission", ""),
                    }
                )

            return public_grants

        except ClientError as error:
            code = self._error_code(error)

            if code in ("AccessDenied", "AllAccessDisabled"):
                return None

            raise

    def _get_public_acl(self, bucket_name: str) -> bool | None:
        """Check whether the bucket ACL grants broad access."""

        details = self._get_public_acl_details(bucket_name)

        if details is None:
            return None

        return bool(details)

    def _get_block_public_access(self, bucket_name: str) -> dict[str, bool] | None:
        """Retrieve the bucket-level Block Public Access settings."""

        try:
            response = self.s3_client.get_public_access_block(Bucket=bucket_name)

            configuration = response.get("PublicAccessBlockConfiguration", {})

            settings = (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            )

            return {setting: configuration.get(setting, False) for setting in settings}

        except ClientError as error:
            code = self._error_code(error)

            if code == "NoSuchPublicAccessBlockConfiguration":
                return {
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": False,
                }

            if code in ("AccessDenied", "AllAccessDisabled"):
                return None

            raise

    def _get_encryption(self, bucket_name: str) -> dict[str, object]:
        """Collect default-encryption evidence for new S3 object uploads."""

        existing_objects = {"status": "not_assessed"}

        try:
            response = self.s3_client.get_bucket_encryption(Bucket=bucket_name)

        except ClientError as error:
            code = self._error_code(error)

            if code == "ServerSideEncryptionConfigurationNotFoundError":
                return {
                    "new_object_default": {
                        "status": "enabled",
                        "configuration_status": "not_configured",
                        "source": "aws_s3_default",
                        "rules": [
                            {
                                "algorithm": "AES256",
                                "kms_key_id": None,
                                "bucket_key_enabled": None,
                            }
                        ],
                    },
                    "existing_objects": existing_objects,
                }

            if code in ("AccessDenied", "AllAccessDisabled"):
                return {
                    "new_object_default": {
                        "status": "enabled",
                        "configuration_status": "unavailable",
                        "source": "aws_s3_service_guarantee",
                        "rules": [],
                    },
                    "existing_objects": existing_objects,
                }

            raise

        configuration = response.get("ServerSideEncryptionConfiguration")

        if not isinstance(configuration, dict):
            configuration = {}

        rules = configuration.get("Rules")

        encryption_rules = []
        malformed_rules_found = False

        if isinstance(rules, list):
            for rule in rules:
                if not isinstance(rule, dict):
                    malformed_rules_found = True
                    continue

                default_encryption = rule.get("ApplyServerSideEncryptionByDefault")

                if not isinstance(default_encryption, dict):
                    malformed_rules_found = True
                    continue

                algorithm = default_encryption.get("SSEAlgorithm")

                if not isinstance(algorithm, str) or not algorithm:
                    malformed_rules_found = True
                    continue

                kms_key_id = default_encryption.get("KMSMasterKeyID")
                bucket_key_enabled = rule.get("BucketKeyEnabled")

                encryption_rules.append(
                    {
                        "algorithm": algorithm,
                        "kms_key_id": (
                            kms_key_id if isinstance(kms_key_id, str) else None
                        ),
                        "bucket_key_enabled": (
                            bucket_key_enabled
                            if isinstance(bucket_key_enabled, bool)
                            else None
                        ),
                    }
                )

        if encryption_rules and malformed_rules_found:
            configuration_status = "partially_recognized"
            source = "bucket_configuration"

        elif encryption_rules:
            configuration_status = "configured"
            source = "bucket_configuration"

        else:
            configuration_status = "unrecognized_response"
            source = "aws_s3_service_guarantee"

        return {
            "new_object_default": {
                "status": "enabled",
                "configuration_status": configuration_status,
                "source": source,
                "rules": encryption_rules,
            },
            "existing_objects": existing_objects,
        }

    def _get_bucket_tags(self, bucket_name: str) -> dict[str, str] | None:
        """Retrieve bucket tags, returning None when access is unavailable."""

        try:
            response = self.s3_client.get_bucket_tagging(Bucket=bucket_name)

            return {tag["Key"]: tag["Value"] for tag in response.get("TagSet", [])}

        except ClientError as error:
            code = self._error_code(error)

            if code == "NoSuchTagSet":
                return {}

            if code in ("AccessDenied", "AllAccessDisabled"):
                return None

            raise

    def collect(self) -> list[CloudResource]:
        """Collect S3 buckets using paginated discovery."""

        paginator = self.s3_client.get_paginator("list_buckets")

        resources = []

        for page in paginator.paginate(PaginationConfig={"PageSize": 1000}):
            for bucket in page.get("Buckets", []):
                bucket_name = bucket["Name"]

                # Prefer the region supplied by ListBuckets.
                bucket_region = bucket.get("BucketRegion")

                if not isinstance(bucket_region, str) or not bucket_region.strip():
                    bucket_region = self._get_bucket_region(bucket_name)

                region_available = isinstance(bucket_region, str) and bool(
                    bucket_region.strip()
                )

                region = bucket_region.strip() if region_available else "unknown"

                public_acl_details = self._get_public_acl_details(bucket_name)
                tags = self._get_bucket_tags(bucket_name)

                resource = CloudResource(
                    id=f"arn:aws:s3:::{bucket_name}",
                    provider="aws",
                    resource_type="storage_bucket",
                    name=bucket_name,
                    region=region,
                    properties={
                        "public_access": self._get_public_access(bucket_name),
                        "public_acl": (
                            None
                            if public_acl_details is None
                            else bool(public_acl_details)
                        ),
                        "public_acl_details": public_acl_details,
                        "block_public_access": self._get_block_public_access(
                            bucket_name
                        ),
                        "encryption": self._get_encryption(bucket_name),
                        "tag_collection_status": (
                            "unavailable" if tags is None else "available"
                        ),
                        "region_collection_status": (
                            "available" if region_available else "unavailable"
                        ),
                    },
                    tags=tags if tags is not None else {},
                )

                resources.append(resource)

        return resources
