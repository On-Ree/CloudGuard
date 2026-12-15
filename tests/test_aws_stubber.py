import boto3
from botocore.stub import Stubber

from cloudguard.collectors.aws import AWSCollector
from cloudguard.scanner import scan_resources

ACCOUNT_ID = "123456789012"
BUCKET_NAME = "cloudguard-stubber-bucket"
BUCKET_REGION = "af-south-1"

ACCOUNT_PUBLIC_ACCESS_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": False,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}

BUCKET_PUBLIC_ACCESS_BLOCK = {
    "BlockPublicAcls": False,
    "IgnorePublicAcls": False,
    "BlockPublicPolicy": False,
    "RestrictPublicBuckets": False,
}


def create_aws_clients():
    """Create AWS SDK clients using fake credentials and a fixed region."""

    session = boto3.Session(
        aws_access_key_id="stubbed-access-key",
        aws_secret_access_key="stubbed-secret-key",
        region_name="us-east-1",
    )

    return (
        session.client("s3"),
        session.client("sts"),
        session.client("s3control"),
    )


def add_bucket_configuration_responses(
    s3_stubber,
    bucket_name,
):
    """Register expected read-only configuration responses for one bucket."""

    expected_bucket = {"Bucket": bucket_name}

    s3_stubber.add_response(
        "get_bucket_acl",
        {"Grants": []},
        expected_params=expected_bucket,
    )

    s3_stubber.add_response(
        "get_bucket_tagging",
        {
            "TagSet": [
                {
                    "Key": "Environment",
                    "Value": "test",
                }
            ]
        },
        expected_params=expected_bucket,
    )

    s3_stubber.add_response(
        "get_bucket_policy_status",
        {
            "PolicyStatus": {
                "IsPublic": False,
            }
        },
        expected_params=expected_bucket,
    )

    s3_stubber.add_response(
        "get_public_access_block",
        {
            "PublicAccessBlockConfiguration": (BUCKET_PUBLIC_ACCESS_BLOCK),
        },
        expected_params=expected_bucket,
    )

    s3_stubber.add_response(
        "get_bucket_encryption",
        {
            "ServerSideEncryptionConfiguration": {
                "Rules": [
                    {
                        "ApplyServerSideEncryptionByDefault": {
                            "SSEAlgorithm": "AES256",
                        }
                    }
                ]
            }
        },
        expected_params=expected_bucket,
    )


def add_account_identity_response(sts_stubber):
    """Register the expected STS caller identity response."""

    sts_stubber.add_response(
        "get_caller_identity",
        {
            "UserId": "stubbed-user",
            "Account": ACCOUNT_ID,
            "Arn": (f"arn:aws:iam::{ACCOUNT_ID}:user/cloudguard-test"),
        },
        expected_params={},
    )


def test_stubber_validates_aws_collection_and_scanner_integration():
    """Validate AWS SDK requests and complete CloudGuard scan integration."""

    s3_client, sts_client, s3control_client = create_aws_clients()

    collector = AWSCollector(
        s3_client=s3_client,
        sts_client=sts_client,
        s3control_client=s3control_client,
    )

    public_acl_grants = [
        {
            "Grantee": {
                "Type": "Group",
                "URI": ("http://acs.amazonaws.com/groups/global/AllUsers"),
            },
            "Permission": "READ",
        }
    ]

    with (
        Stubber(s3_client) as s3_stubber,
        Stubber(sts_client) as sts_stubber,
        Stubber(s3control_client) as s3control_stubber,
    ):
        s3_stubber.add_response(
            "list_buckets",
            {
                "Buckets": [
                    {
                        "Name": BUCKET_NAME,
                    }
                ],
                "Owner": {
                    "ID": "stubbed-owner-id",
                },
            },
            expected_params={
                "MaxBuckets": 1000,
            },
        )

        s3_stubber.add_client_error(
            "head_bucket",
            service_error_code="AccessDenied",
            service_message="Access denied",
            http_status_code=403,
            expected_params={
                "Bucket": BUCKET_NAME,
            },
            response_meta={
                "HTTPHeaders": {
                    "x-amz-bucket-region": BUCKET_REGION,
                }
            },
        )

        s3_stubber.add_response(
            "get_bucket_acl",
            {
                "Grants": public_acl_grants,
            },
            expected_params={
                "Bucket": BUCKET_NAME,
            },
        )

        s3_stubber.add_response(
            "get_bucket_tagging",
            {
                "TagSet": [
                    {
                        "Key": "Environment",
                        "Value": "test",
                    }
                ],
            },
            expected_params={
                "Bucket": BUCKET_NAME,
            },
        )

        s3_stubber.add_response(
            "get_bucket_policy_status",
            {
                "PolicyStatus": {
                    "IsPublic": False,
                }
            },
            expected_params={
                "Bucket": BUCKET_NAME,
            },
        )

        s3_stubber.add_response(
            "get_public_access_block",
            {
                "PublicAccessBlockConfiguration": (BUCKET_PUBLIC_ACCESS_BLOCK),
            },
            expected_params={
                "Bucket": BUCKET_NAME,
            },
        )

        s3_stubber.add_response(
            "get_bucket_encryption",
            {
                "ServerSideEncryptionConfiguration": {
                    "Rules": [
                        {
                            "ApplyServerSideEncryptionByDefault": {
                                "SSEAlgorithm": "AES256",
                            }
                        }
                    ]
                }
            },
            expected_params={
                "Bucket": BUCKET_NAME,
            },
        )

        add_account_identity_response(sts_stubber)

        s3control_stubber.add_response(
            "get_public_access_block",
            {
                "PublicAccessBlockConfiguration": (ACCOUNT_PUBLIC_ACCESS_BLOCK),
            },
            expected_params={
                "AccountId": ACCOUNT_ID,
            },
        )

        resources = collector.collect()

        assert len(resources) == 1

        resource = resources[0]

        assert resource.provider == "aws"
        assert resource.resource_type == "storage_bucket"
        assert resource.name == BUCKET_NAME
        assert resource.region == BUCKET_REGION

        assert resource.properties["public_access"] is False

        assert resource.properties["public_acl_details"] == [
            {
                "grantee": "AllUsers",
                "permission": "READ",
            }
        ]

        assert resource.properties["block_public_access"] == (
            BUCKET_PUBLIC_ACCESS_BLOCK
        )

        assert resource.properties["account_block_public_access"] == {
            "status": "configured",
            "configuration": ACCOUNT_PUBLIC_ACCESS_BLOCK,
        }

        assert (
            resource.properties["encryption"]["new_object_default"]["status"]
            == "enabled"
        )

        assert resource.tags == {
            "Environment": "test",
        }

        findings = scan_resources(resources)

        acl_findings = [
            finding for finding in findings if finding.rule_id == "STORAGE004"
        ]

        assert len(acl_findings) == 1

        assert "Account-level BlockPublicAcls is enabled" in acl_findings[0].description

        s3_stubber.assert_no_pending_responses()
        sts_stubber.assert_no_pending_responses()
        s3control_stubber.assert_no_pending_responses()


def test_stubber_validates_account_access_denied_handling():
    """Verify that S3 Control AccessDenied is handled correctly."""

    _, sts_client, s3control_client = create_aws_clients()

    collector = AWSCollector(
        s3_client=create_aws_clients()[0],
        sts_client=sts_client,
        s3control_client=s3control_client,
    )

    with (
        Stubber(sts_client) as sts_stubber,
        Stubber(s3control_client) as s3control_stubber,
    ):
        add_account_identity_response(sts_stubber)

        s3control_stubber.add_client_error(
            "get_public_access_block",
            service_error_code="AccessDenied",
            service_message="Access denied",
            http_status_code=403,
            expected_params={
                "AccountId": ACCOUNT_ID,
            },
        )

        result = collector._get_account_public_access_block()

        assert result == {
            "status": "unavailable",
            "configuration": None,
        }

        sts_stubber.assert_no_pending_responses()
        s3control_stubber.assert_no_pending_responses()


def test_stubber_validates_account_configuration_not_configured():
    """Verify AWS's missing account configuration response."""

    s3_client, sts_client, s3control_client = create_aws_clients()

    collector = AWSCollector(
        s3_client=s3_client,
        sts_client=sts_client,
        s3control_client=s3control_client,
    )

    with (
        Stubber(sts_client) as sts_stubber,
        Stubber(s3control_client) as s3control_stubber,
    ):
        add_account_identity_response(sts_stubber)

        s3control_stubber.add_client_error(
            "get_public_access_block",
            service_error_code="NoSuchPublicAccessBlockConfiguration",
            service_message="Configuration not found",
            http_status_code=404,
            expected_params={
                "AccountId": ACCOUNT_ID,
            },
        )

        result = collector._get_account_public_access_block()

        assert result == {
            "status": "not_configured",
            "configuration": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
        }

        sts_stubber.assert_no_pending_responses()
        s3control_stubber.assert_no_pending_responses()


def test_stubber_validates_paginated_bucket_discovery():
    """Verify that multiple bucket pages are collected correctly."""

    s3_client, sts_client, s3control_client = create_aws_clients()

    collector = AWSCollector(
        s3_client=s3_client,
        sts_client=sts_client,
        s3control_client=s3control_client,
    )

    first_bucket = "cloudguard-stubber-bucket-one"
    second_bucket = "cloudguard-stubber-bucket-two"

    with (
        Stubber(s3_client) as s3_stubber,
        Stubber(sts_client) as sts_stubber,
        Stubber(s3control_client) as s3control_stubber,
    ):
        # First bucket discovery page.
        s3_stubber.add_response(
            "list_buckets",
            {
                "Buckets": [
                    {
                        "Name": first_bucket,
                        "BucketRegion": "eu-west-1",
                    }
                ],
                "Owner": {
                    "ID": "stubbed-owner-id",
                },
                "ContinuationToken": "second-page-token",
            },
            expected_params={
                "MaxBuckets": 1000,
            },
        )

        add_account_identity_response(sts_stubber)

        s3control_stubber.add_response(
            "get_public_access_block",
            {
                "PublicAccessBlockConfiguration": (ACCOUNT_PUBLIC_ACCESS_BLOCK),
            },
            expected_params={
                "AccountId": ACCOUNT_ID,
            },
        )

        add_bucket_configuration_responses(
            s3_stubber,
            first_bucket,
        )

        # Second discovery page.
        s3_stubber.add_response(
            "list_buckets",
            {
                "Buckets": [
                    {
                        "Name": second_bucket,
                        "BucketRegion": "af-south-1",
                    }
                ],
                "Owner": {
                    "ID": "stubbed-owner-id",
                },
            },
            expected_params={
                "MaxBuckets": 1000,
                "ContinuationToken": "second-page-token",
            },
        )

        add_bucket_configuration_responses(
            s3_stubber,
            second_bucket,
        )

        resources = collector.collect()

        assert len(resources) == 2

        assert resources[0].name == first_bucket
        assert resources[0].region == "eu-west-1"

        assert resources[1].name == second_bucket
        assert resources[1].region == "af-south-1"

        # Account-level configuration must only be retrieved once.
        assert all(
            resource.properties["account_block_public_access"]["status"] == "configured"
            for resource in resources
        )

        s3_stubber.assert_no_pending_responses()
        sts_stubber.assert_no_pending_responses()
        s3control_stubber.assert_no_pending_responses()
