from botocore.exceptions import ClientError

from cloudguard.collectors.base import BaseCollector
from cloudguard.models import CloudResource


class AWSCollector(BaseCollector):
    """Collect S3 bucket configurations from AWS."""

    def __init__(self, s3_client=None):
        """Initialize the collector with an optional S3 client."""

        if s3_client is None:
            import boto3

            s3_client = boto3.client("s3")

        self.s3_client = s3_client

    @staticmethod
    def _error_code(error: ClientError) -> str:
        """Extract the AWS error code from a ClientError."""

        return error.response.get("Error", {}).get("Code", "")

    def _get_bucket_region(self, bucket_name: str) -> str:
        """Retrieve the AWS region containing a bucket."""

        response = self.s3_client.get_bucket_location(Bucket=bucket_name)

        region = response.get("LocationConstraint")

        if region is None:
            return "us-east-1"

        if region == "EU":
            return "eu-west-1"

        return region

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

    def _get_public_acl(self, bucket_name: str) -> bool | None:
        """Check whether the bucket ACL grants broad access."""

        try:
            response = self.s3_client.get_bucket_acl(Bucket=bucket_name)

            public_groups = {
                "http://acs.amazonaws.com/groups/global/AllUsers",
                "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
            }

            for grant in response.get("Grants", []):
                grantee = grant.get("Grantee", {})

                if (
                    grantee.get("Type") == "Group"
                    and grantee.get("URI") in public_groups
                ):
                    return True

            return False

        except ClientError as error:
            code = self._error_code(error)

            if code in ("AccessDenied", "AllAccessDisabled"):
                return None

            raise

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

    def _get_encryption(self, bucket_name: str) -> bool | None:
        """Check whether S3 server-side encryption is enabled."""

        try:
            response = self.s3_client.get_bucket_encryption(Bucket=bucket_name)

            rules = response.get("ServerSideEncryptionConfiguration", {}).get(
                "Rules", []
            )

            if rules:
                return True

            return None

        except ClientError as error:
            code = self._error_code(error)

            if code == "ServerSideEncryptionConfigurationNotFoundError":
                # S3 applies default SSE-S3 encryption to new objects.
                return True

            if code in ("AccessDenied", "AllAccessDisabled"):
                return None

            raise

    def _get_bucket_tags(self, bucket_name: str) -> dict[str, str]:
        """Retrieve the bucket's tags."""

        try:
            response = self.s3_client.get_bucket_tagging(Bucket=bucket_name)

            return {tag["Key"]: tag["Value"] for tag in response.get("TagSet", [])}

        except ClientError as error:
            code = self._error_code(error)

            if code == "NoSuchTagSet":
                return {}

            if code in ("AccessDenied", "AllAccessDisabled"):
                raise PermissionError(
                    f"Cannot inspect tags for bucket '{bucket_name}'."
                ) from error

            raise

    def collect(self) -> list[CloudResource]:
        """Collect S3 buckets and convert them into CloudResource objects."""

        response = self.s3_client.list_buckets()

        resources = []

        for bucket in response.get("Buckets", []):
            bucket_name = bucket["Name"]

            resource = CloudResource(
                id=f"arn:aws:s3:::{bucket_name}",
                provider="aws",
                resource_type="storage_bucket",
                name=bucket_name,
                region=self._get_bucket_region(bucket_name),
                properties={
                    "public_access": self._get_public_access(bucket_name),
                    "public_acl": self._get_public_acl(bucket_name),
                    "block_public_access": self._get_block_public_access(bucket_name),
                    "encryption": self._get_encryption(bucket_name),
                },
                tags=self._get_bucket_tags(bucket_name),
            )

            resources.append(resource)

        return resources
