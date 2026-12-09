from unittest.mock import Mock

from cloudguard.collectors.aws import AWSCollector


def test_collect_s3_bucket_converts_to_cloud_resource():
    s3_client = Mock()

    s3_client.list_buckets.return_value = {"Buckets": [{"Name": "company-backups"}]}

    s3_client.get_bucket_location.return_value = {"LocationConstraint": "eu-west-1"}

    s3_client.get_bucket_policy_status.return_value = {
        "PolicyStatus": {"IsPublic": True}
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
    assert resource.properties["encryption"] is True

    assert resource.tags["Environment"] == "production"
