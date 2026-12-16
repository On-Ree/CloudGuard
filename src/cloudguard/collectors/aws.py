from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    HTTPClientError,
)
from botocore.exceptions import (
    ConnectionError as BotocoreConnectionError,
)

from cloudguard.collectors.base import BaseCollector
from cloudguard.models import CloudResource


class AWSCollector(BaseCollector):
    """Collect S3 bucket and account-level security configurations."""

    PUBLIC_GROUPS = {
        "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": (
            "AuthenticatedUsers"
        ),
    }

    PUBLIC_ACCESS_BLOCK_SETTINGS = (
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    )

    def __init__(
        self,
        s3_client=None,
        sts_client=None,
        s3control_client=None,
    ):
        """Initialize the collector with optional injectable AWS clients."""

        if s3_client is None:
            import boto3

            session = boto3.Session()

            s3_client = session.client("s3")

            if sts_client is None:
                sts_client = session.client("sts")

            if s3control_client is None:
                s3control_client = session.client("s3control")

        self.s3_client = s3_client
        self.sts_client = sts_client
        self.s3control_client = s3control_client

    @staticmethod
    def _error_code(error: ClientError) -> str:
        """Extract the AWS error code from a ClientError."""

        return error.response.get("Error", {}).get("Code", "")

    def _get_account_public_access_block(self) -> dict[str, object]:
        """Retrieve effective account-level S3 Block Public Access settings."""

        unavailable = {
            "status": "unavailable",
            "configuration": None,
        }

        if self.sts_client is None or self.s3control_client is None:
            return unavailable

        try:
            identity = self.sts_client.get_caller_identity()

        except (BotoCoreError, ClientError):
            return unavailable

        if not isinstance(identity, dict):
            return {
                "status": "unrecognized",
                "configuration": None,
            }

        account_id = identity.get("Account")

        if (
            not isinstance(account_id, str)
            or len(account_id) != 12
            or not account_id.isdigit()
        ):
            return {
                "status": "unrecognized",
                "configuration": None,
            }

        try:
            response = self.s3control_client.get_public_access_block(
                AccountId=account_id
            )

        except ClientError as error:
            code = self._error_code(error)

            if code == "NoSuchPublicAccessBlockConfiguration":
                return {
                    "status": "not_configured",
                    "configuration": {
                        setting: False for setting in self.PUBLIC_ACCESS_BLOCK_SETTINGS
                    },
                }

            if code in ("AccessDenied", "AllAccessDisabled"):
                return unavailable

            raise

        except BotoCoreError:
            return unavailable

        configuration = response.get("PublicAccessBlockConfiguration")

        if not isinstance(configuration, dict):
            return {
                "status": "unrecognized",
                "configuration": None,
            }

        settings = {}
        configuration_complete = True

        for setting in self.PUBLIC_ACCESS_BLOCK_SETTINGS:
            value = configuration.get(setting)

            if isinstance(value, bool):
                settings[setting] = value
            else:
                settings[setting] = None
                configuration_complete = False

        return {
            "status": ("configured" if configuration_complete else "unrecognized"),
            "configuration": settings,
        }

    def _get_bucket_region(self, bucket_name: str) -> str | None:
        """Retrieve a bucket's region using the HeadBucket response."""

        try:
            response = self.s3_client.head_bucket(Bucket=bucket_name)

        except ClientError as error:
            # S3 may return the bucket region even when access is denied.
            response = error.response

        except (BotocoreConnectionError, HTTPClientError):
            return None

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

        except (BotocoreConnectionError, HTTPClientError):
            return None

    def _get_public_acl_details(
        self,
        bucket_name: str,
    ) -> list[dict[str, str]] | None:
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

        except (BotocoreConnectionError, HTTPClientError):
            return None

    def _get_public_acl(self, bucket_name: str) -> bool | None:
        """Check whether the bucket ACL grants broad access."""

        details = self._get_public_acl_details(bucket_name)

        if details is None:
            return None

        return bool(details)

    def _get_block_public_access(
        self,
        bucket_name: str,
    ) -> dict[str, bool | None] | None:
        """Retrieve bucket-level Block Public Access settings.

        Missing or invalid settings are represented as None because their
        state cannot be established from the response.
        """

        try:
            response = self.s3_client.get_public_access_block(Bucket=bucket_name)

            configuration = response.get("PublicAccessBlockConfiguration")

            if not isinstance(configuration, dict):
                return {setting: None for setting in self.PUBLIC_ACCESS_BLOCK_SETTINGS}

            return {
                setting: (
                    configuration[setting]
                    if isinstance(configuration.get(setting), bool)
                    else None
                )
                for setting in self.PUBLIC_ACCESS_BLOCK_SETTINGS
            }

        except ClientError as error:
            code = self._error_code(error)

            if code == "NoSuchPublicAccessBlockConfiguration":
                return {setting: False for setting in self.PUBLIC_ACCESS_BLOCK_SETTINGS}

            if code in ("AccessDenied", "AllAccessDisabled"):
                return None

            raise

        except (BotocoreConnectionError, HTTPClientError):
            return None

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

        except (BotocoreConnectionError, HTTPClientError):
            return {
                "new_object_default": {
                    "status": "enabled",
                    "configuration_status": "unavailable",
                    "source": "aws_s3_service_guarantee",
                    "rules": [],
                },
                "existing_objects": existing_objects,
            }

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

        except (BotocoreConnectionError, HTTPClientError):
            return None

    def collect(self) -> list[CloudResource]:
        """Collect S3 buckets and their security configurations."""

        paginator = self.s3_client.get_paginator("list_buckets")

        resources = []
        account_block_public_access = None
        account_configuration_collected = False

        for page in paginator.paginate(PaginationConfig={"PageSize": 1000}):
            for bucket in page.get("Buckets", []):
                bucket_name = bucket["Name"]

                # Collect account-level settings once per scan.
                if not account_configuration_collected:
                    account_block_public_access = (
                        self._get_account_public_access_block()
                    )
                    account_configuration_collected = True

                # Prefer the region supplied by ListBuckets.
                bucket_region = bucket.get("BucketRegion")

                if not isinstance(bucket_region, str) or not bucket_region.strip():
                    bucket_region = self._get_bucket_region(bucket_name)

                region_available = isinstance(
                    bucket_region,
                    str,
                ) and bool(bucket_region.strip())

                region = bucket_region.strip() if region_available else "unknown"

                public_acl_details = self._get_public_acl_details(bucket_name)
                tags = self._get_bucket_tags(bucket_name)

                account_evidence = {
                    "status": account_block_public_access["status"],
                    "configuration": (
                        dict(account_block_public_access["configuration"])
                        if isinstance(
                            account_block_public_access["configuration"],
                            dict,
                        )
                        else None
                    ),
                }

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
                        "block_public_access": (
                            self._get_block_public_access(bucket_name)
                        ),
                        "account_block_public_access": account_evidence,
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
