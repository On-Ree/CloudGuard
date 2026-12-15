from unittest.mock import Mock

from botocore.exceptions import ClientError, EndpointConnectionError

from cloudguard.collectors.aws import AWSCollector

ACCOUNT_ID = "123456789012"

PUBLIC_ACCESS_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def create_client_error(code, operation):
    return ClientError(
        {
            "Error": {
                "Code": code,
                "Message": "Test AWS error",
            }
        },
        operation,
    )


def create_collector():
    sts_client = Mock()
    s3control_client = Mock()

    sts_client.get_caller_identity.return_value = {
        "Account": ACCOUNT_ID,
    }

    collector = AWSCollector(
        s3_client=Mock(),
        sts_client=sts_client,
        s3control_client=s3control_client,
    )

    return collector, sts_client, s3control_client


def test_account_public_access_returns_configured_settings():
    collector, sts_client, s3control_client = create_collector()

    s3control_client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": PUBLIC_ACCESS_BLOCK,
    }

    result = collector._get_account_public_access_block()

    assert result == {
        "status": "configured",
        "configuration": PUBLIC_ACCESS_BLOCK,
    }

    sts_client.get_caller_identity.assert_called_once_with()

    s3control_client.get_public_access_block.assert_called_once_with(
        AccountId=ACCOUNT_ID
    )


def test_account_public_access_returns_not_configured():
    collector, _, s3control_client = create_collector()

    s3control_client.get_public_access_block.side_effect = create_client_error(
        "NoSuchPublicAccessBlockConfiguration",
        "GetPublicAccessBlock",
    )

    result = collector._get_account_public_access_block()

    assert result["status"] == "not_configured"

    assert result["configuration"] == {
        "BlockPublicAcls": False,
        "IgnorePublicAcls": False,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False,
    }


def test_account_public_access_returns_unavailable_when_denied():
    collector, _, s3control_client = create_collector()

    s3control_client.get_public_access_block.side_effect = create_client_error(
        "AccessDenied",
        "GetPublicAccessBlock",
    )

    result = collector._get_account_public_access_block()

    assert result == {
        "status": "unavailable",
        "configuration": None,
    }


def test_account_public_access_rejects_invalid_account_id():
    collector, sts_client, s3control_client = create_collector()

    sts_client.get_caller_identity.return_value = {
        "Account": "invalid-account",
    }

    result = collector._get_account_public_access_block()

    assert result == {
        "status": "unrecognized",
        "configuration": None,
    }

    s3control_client.get_public_access_block.assert_not_called()


def test_account_public_access_preserves_partial_configuration():
    collector, _, s3control_client = create_collector()

    s3control_client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
        }
    }

    result = collector._get_account_public_access_block()

    assert result["status"] == "unrecognized"

    assert result["configuration"] == {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": None,
        "RestrictPublicBuckets": None,
    }


def test_account_public_access_is_collected_once_per_scan():
    s3_client = Mock()
    sts_client = Mock()
    s3control_client = Mock()

    sts_client.get_caller_identity.return_value = {
        "Account": ACCOUNT_ID,
    }

    s3control_client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": PUBLIC_ACCESS_BLOCK,
    }

    s3_client.get_paginator.return_value.paginate.return_value = [
        {
            "Buckets": [
                {
                    "Name": "bucket-one",
                    "BucketRegion": "eu-west-1",
                },
                {
                    "Name": "bucket-two",
                    "BucketRegion": "af-south-1",
                },
            ]
        }
    ]

    s3_client.get_bucket_policy_status.return_value = {
        "PolicyStatus": {
            "IsPublic": False,
        }
    }

    s3_client.get_bucket_acl.return_value = {
        "Grants": [],
    }

    s3_client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        }
    }

    s3_client.get_bucket_encryption.return_value = {
        "ServerSideEncryptionConfiguration": {
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "AES256",
                    }
                }
            ]
        }
    }

    s3_client.get_bucket_tagging.return_value = {
        "TagSet": [],
    }

    collector = AWSCollector(
        s3_client=s3_client,
        sts_client=sts_client,
        s3control_client=s3control_client,
    )

    resources = collector.collect()

    assert len(resources) == 2

    sts_client.get_caller_identity.assert_called_once_with()

    s3control_client.get_public_access_block.assert_called_once_with(
        AccountId=ACCOUNT_ID
    )

    for resource in resources:
        assert resource.properties["account_block_public_access"] == {
            "status": "configured",
            "configuration": PUBLIC_ACCESS_BLOCK,
        }


def test_account_public_access_returns_unavailable_when_sts_connection_fails():
    collector, sts_client, s3control_client = create_collector()

    sts_client.get_caller_identity.side_effect = EndpointConnectionError(
        endpoint_url="https://sts.amazonaws.com"
    )

    result = collector._get_account_public_access_block()

    assert result == {
        "status": "unavailable",
        "configuration": None,
    }

    s3control_client.get_public_access_block.assert_not_called()


def test_account_public_access_returns_unavailable_when_s3control_connection_fails():
    collector, sts_client, s3control_client = create_collector()

    s3control_client.get_public_access_block.side_effect = EndpointConnectionError(
        endpoint_url="https://s3-control.amazonaws.com"
    )

    result = collector._get_account_public_access_block()

    assert result == {
        "status": "unavailable",
        "configuration": None,
    }

    sts_client.get_caller_identity.assert_called_once_with()

    s3control_client.get_public_access_block.assert_called_once_with(
        AccountId=ACCOUNT_ID
    )
