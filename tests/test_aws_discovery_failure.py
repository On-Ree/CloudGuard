from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from cloudguard.collectors.aws import AWSCollector


def test_collection_fails_instead_of_returning_partial_inventory():
    s3_client = Mock()
    paginator = Mock()

    first_page = {
        "Buckets": [
            {
                "Name": "first-page-bucket",
                "BucketRegion": "af-south-1",
            }
        ],
        "ContinuationToken": "next-page-token",
    }

    def pages():
        yield first_page

        raise ClientError(
            {
                "Error": {
                    "Code": "InternalError",
                    "Message": "Simulated discovery failure",
                }
            },
            "ListBuckets",
        )

    paginator.paginate.return_value = pages()
    s3_client.get_paginator.return_value = paginator

    collector = AWSCollector(s3_client=s3_client)

    collector._get_account_public_access_block = Mock(
        return_value={
            "status": "unavailable",
            "configuration": None,
        }
    )
    collector._get_public_acl_details = Mock(return_value=[])
    collector._get_bucket_tags = Mock(return_value={"Environment": "test"})
    collector._get_public_access = Mock(return_value=False)
    collector._get_block_public_access = Mock(return_value=None)
    collector._get_encryption = Mock(
        return_value={
            "new_object_default": {
                "status": "enabled",
                "configuration_status": "unavailable",
                "source": "aws_s3_service_guarantee",
                "rules": [],
            },
            "existing_objects": {
                "status": "not_assessed",
            },
        }
    )

    with pytest.raises(ClientError, match="Simulated discovery failure"):
        collector.collect()

    # Confirm that the first page was actually processed before
    # the later-page failure occurred.
    collector._get_public_access.assert_called_once_with("first-page-bucket")
