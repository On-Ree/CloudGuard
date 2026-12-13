from unittest.mock import Mock

from botocore.exceptions import ClientError

from cloudguard.collectors.aws import AWSCollector


def test_collect_s3_bucket_converts_to_cloud_resource():
    s3_client = Mock()

    s3_client.list_buckets.return_value = {"Buckets": [{"Name": "company-backups"}]}

    s3_client.get_bucket_location.return_value = {"LocationConstraint": "eu-west-1"}

    s3_client.get_bucket_policy_status.return_value = {
        "PolicyStatus": {"IsPublic": True}
    }

    s3_client.get_bucket_acl.return_value = {
        "Grants": [
            {
                "Grantee": {
                    "Type": "Group",
                    "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
                },
                "Permission": "READ",
            }
        ]
    }

    s3_client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    }

    s3_client.get_bucket_encryption.return_value = {
        "ServerSideEncryptionConfiguration": {
            "Rules": [
                {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
            ]
        }
    }

    s3_client.get_bucket_tagging.return_value = {
        "TagSet": [{"Key": "Environment", "Value": "production"}]
    }

    collector = AWSCollector(s3_client=s3_client)

    resources = collector.collect()

    assert len(resources) == 1

    resource = resources[0]

    assert resource.provider == "aws"
    assert resource.resource_type == "storage_bucket"
    assert resource.name == "company-backups"
    assert resource.region == "eu-west-1"

    assert resource.properties["public_access"] is True
    assert resource.properties["public_acl"] is True

    assert resource.properties["encryption"] == {
        "new_object_default": {
            "status": "enabled",
            "configuration_status": "configured",
            "source": "bucket_configuration",
            "rules": [
                {
                    "algorithm": "AES256",
                    "kms_key_id": None,
                    "bucket_key_enabled": None,
                }
            ],
        },
        "existing_objects": {
            "status": "not_assessed",
        },
    }

    assert resource.properties["block_public_access"] == {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }

    assert resource.properties["tag_collection_status"] == "available"
    assert resource.tags["Environment"] == "production"


def test_public_acl_returns_false_when_no_public_grants():
    s3_client = Mock()

    s3_client.get_bucket_acl.return_value = {
        "Grants": [
            {
                "Grantee": {
                    "Type": "CanonicalUser",
                    "ID": "example-canonical-user-id",
                },
                "Permission": "FULL_CONTROL",
            }
        ]
    }

    collector = AWSCollector(s3_client=s3_client)

    result = collector._get_public_acl("company-backups")

    assert result is False


def test_public_acl_details_identifies_public_read_permission():
    s3_client = Mock()

    s3_client.get_bucket_acl.return_value = {
        "Grants": [
            {
                "Grantee": {
                    "Type": "Group",
                    "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
                },
                "Permission": "READ",
            }
        ]
    }

    collector = AWSCollector(s3_client=s3_client)

    result = collector._get_public_acl_details("company-backups")

    assert result == [
        {
            "grantee": "AllUsers",
            "permission": "READ",
        }
    ]


def test_public_acl_returns_none_when_access_is_denied():
    s3_client = Mock()

    s3_client.get_bucket_acl.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Access denied",
            }
        },
        "GetBucketAcl",
    )

    collector = AWSCollector(s3_client=s3_client)

    result = collector._get_public_acl("company-backups")

    assert result is None


def test_block_public_access_returns_all_enabled_settings():
    s3_client = Mock()

    s3_client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    }

    collector = AWSCollector(s3_client=s3_client)

    result = collector._get_block_public_access("company-backups")

    assert result == {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }


def test_block_public_access_returns_false_when_configuration_is_missing():
    s3_client = Mock()

    s3_client.get_public_access_block.side_effect = ClientError(
        {
            "Error": {
                "Code": "NoSuchPublicAccessBlockConfiguration",
                "Message": "Configuration not found",
            }
        },
        "GetPublicAccessBlock",
    )

    collector = AWSCollector(s3_client=s3_client)

    result = collector._get_block_public_access("company-backups")

    assert result == {
        "BlockPublicAcls": False,
        "IgnorePublicAcls": False,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False,
    }


def test_block_public_access_returns_none_when_access_is_denied():
    s3_client = Mock()

    s3_client.get_public_access_block.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Access denied",
            }
        },
        "GetPublicAccessBlock",
    )

    collector = AWSCollector(s3_client=s3_client)

    result = collector._get_block_public_access("company-backups")

    assert result is None


def test_encryption_uses_aws_default_when_configuration_is_missing():
    s3_client = Mock()

    s3_client.get_bucket_encryption.side_effect = ClientError(
        {
            "Error": {
                "Code": "ServerSideEncryptionConfigurationNotFoundError",
                "Message": "Configuration not found",
            }
        },
        "GetBucketEncryption",
    )

    collector = AWSCollector(s3_client=s3_client)

    result = collector._get_encryption("company-backups")

    assert result["new_object_default"]["status"] == "enabled"
    assert result["new_object_default"]["configuration_status"] == "not_configured"
    assert result["new_object_default"]["source"] == "aws_s3_default"
    assert result["new_object_default"]["rules"][0]["algorithm"] == "AES256"
    assert result["existing_objects"]["status"] == "not_assessed"


def test_encryption_preserves_aws_default_when_access_is_denied():
    s3_client = Mock()

    s3_client.get_bucket_encryption.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Access denied",
            }
        },
        "GetBucketEncryption",
    )

    collector = AWSCollector(s3_client=s3_client)

    result = collector._get_encryption("company-backups")

    assert result["new_object_default"]["status"] == "enabled"
    assert result["new_object_default"]["configuration_status"] == "unavailable"
    assert result["new_object_default"]["source"] == "aws_s3_service_guarantee"
    assert result["new_object_default"]["rules"] == []
    assert result["existing_objects"]["status"] == "not_assessed"


def test_encryption_collects_kms_configuration_details():
    s3_client = Mock()

    s3_client.get_bucket_encryption.return_value = {
        "ServerSideEncryptionConfiguration": {
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": "example-kms-key-id",
                    },
                    "BucketKeyEnabled": True,
                }
            ]
        }
    }

    collector = AWSCollector(s3_client=s3_client)

    result = collector._get_encryption("company-backups")

    encryption_rule = result["new_object_default"]["rules"][0]

    assert encryption_rule["algorithm"] == "aws:kms"
    assert encryption_rule["kms_key_id"] == "example-kms-key-id"
    assert encryption_rule["bucket_key_enabled"] is True
    assert result["existing_objects"]["status"] == "not_assessed"


def test_bucket_tags_returns_none_when_access_is_denied():
    s3_client = Mock()

    s3_client.get_bucket_tagging.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Access denied",
            }
        },
        "GetBucketTagging",
    )

    collector = AWSCollector(s3_client=s3_client)

    result = collector._get_bucket_tags("company-backups")

    assert result is None


def test_bucket_tags_returns_empty_dict_when_no_tag_set_exists():
    s3_client = Mock()

    s3_client.get_bucket_tagging.side_effect = ClientError(
        {
            "Error": {
                "Code": "NoSuchTagSet",
                "Message": "The bucket has no tag set",
            }
        },
        "GetBucketTagging",
    )

    collector = AWSCollector(s3_client=s3_client)

    result = collector._get_bucket_tags("company-backups")

    assert result == {}


def test_collect_continues_when_one_bucket_tag_access_is_denied():
    s3_client = Mock()

    s3_client.list_buckets.return_value = {
        "Buckets": [
            {"Name": "restricted-bucket"},
            {"Name": "accessible-bucket"},
        ]
    }

    s3_client.get_bucket_location.return_value = {"LocationConstraint": "eu-west-1"}

    s3_client.get_bucket_policy_status.return_value = {
        "PolicyStatus": {"IsPublic": False}
    }

    s3_client.get_bucket_acl.return_value = {"Grants": []}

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
                {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
            ]
        }
    }

    s3_client.get_bucket_tagging.side_effect = [
        ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": "Access denied",
                }
            },
            "GetBucketTagging",
        ),
        {"TagSet": [{"Key": "Environment", "Value": "production"}]},
    ]

    collector = AWSCollector(s3_client=s3_client)

    resources = collector.collect()

    assert len(resources) == 2

    restricted = resources[0]
    accessible = resources[1]

    assert restricted.name == "restricted-bucket"
    assert restricted.tags == {}
    assert restricted.properties["tag_collection_status"] == "unavailable"

    assert accessible.name == "accessible-bucket"
    assert accessible.tags == {"Environment": "production"}
    assert accessible.properties["tag_collection_status"] == "available"
