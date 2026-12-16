import pytest

from cloudguard.models import CloudResource, Finding
from cloudguard.rules.storage import check_public_storage_access


def create_resource(properties):
    return CloudResource(
        id="arn:aws:s3:::test-bucket",
        provider="aws",
        resource_type="storage_bucket",
        name="test-bucket",
        region="af-south-1",
        properties=properties,
        tags={},
    )


def test_public_policy_generates_critical_finding():
    resource = create_resource(
        {
            "public_access": True,
        }
    )

    finding = check_public_storage_access(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE001"
    assert finding.severity == "CRITICAL"
    assert "AWS classifies as public" in finding.description


def test_bucket_restrict_public_buckets_is_reported():
    resource = create_resource(
        {
            "public_access": True,
            "block_public_access": {
                "RestrictPublicBuckets": True,
            },
        }
    )

    finding = check_public_storage_access(resource)

    assert isinstance(finding, Finding)
    assert "Bucket-level RestrictPublicBuckets is enabled" in finding.description
    assert "policy is still classified as public" in finding.description


def test_account_restrict_public_buckets_is_reported():
    resource = create_resource(
        {
            "public_access": True,
            "account_block_public_access": {
                "status": "configured",
                "configuration": {
                    "RestrictPublicBuckets": True,
                },
            },
        }
    )

    finding = check_public_storage_access(resource)

    assert isinstance(finding, Finding)
    assert "Account-level RestrictPublicBuckets is enabled" in finding.description


def test_bucket_and_account_restrictions_are_both_reported():
    resource = create_resource(
        {
            "public_access": True,
            "block_public_access": {
                "RestrictPublicBuckets": True,
            },
            "account_block_public_access": {
                "status": "configured",
                "configuration": {
                    "RestrictPublicBuckets": True,
                },
            },
        }
    )

    finding = check_public_storage_access(resource)

    assert isinstance(finding, Finding)
    assert "Bucket-level and account-level RestrictPublicBuckets" in (
        finding.description
    )


def test_disabled_bucket_and_account_restrictions_are_reported():
    resource = create_resource(
        {
            "public_access": True,
            "block_public_access": {
                "RestrictPublicBuckets": False,
            },
            "account_block_public_access": {
                "status": "not_configured",
                "configuration": {
                    "RestrictPublicBuckets": False,
                },
            },
        }
    )

    finding = check_public_storage_access(resource)

    assert isinstance(finding, Finding)
    assert "Neither bucket-level nor account-level RestrictPublicBuckets" in (
        finding.description
    )


@pytest.mark.parametrize(
    "properties",
    [
        {
            "public_access": True,
            "block_public_access": None,
            "account_block_public_access": {
                "status": "unavailable",
                "configuration": None,
            },
        },
        {
            "public_access": True,
            "block_public_access": {
                "RestrictPublicBuckets": False,
            },
            "account_block_public_access": {
                "status": "unavailable",
                "configuration": None,
            },
        },
        {
            "public_access": True,
            "block_public_access": {},
            "account_block_public_access": {
                "status": "unrecognized",
                "configuration": None,
            },
        },
    ],
)
def test_unknown_restriction_evidence_is_not_assumed_disabled(properties):
    finding = check_public_storage_access(create_resource(properties))

    assert isinstance(finding, Finding)
    assert "could not be fully confirmed" in finding.description


def test_private_policy_does_not_generate_finding():
    resource = create_resource(
        {
            "public_access": False,
        }
    )

    assert check_public_storage_access(resource) is None


def test_non_storage_resource_does_not_generate_finding():
    resource = create_resource(
        {
            "public_access": True,
        }
    )

    resource.resource_type = "database"

    assert check_public_storage_access(resource) is None
