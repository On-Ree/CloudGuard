from cloudguard.models import CloudResource, Finding
from cloudguard.rules.storage import (
    check_environment_tag,
    check_public_storage_access,
    check_storage_encryption,
)


def test_public_storage_access_detected():
    resource = CloudResource(
        id="bucket-001",
        provider="aws",
        resource_type="storage_bucket",
        name="test-bucket",
        region="af-south-1",
        properties={"public_access": True},
    )

    finding = check_public_storage_access(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE001"
    assert finding.severity == "CRITICAL"


def test_private_storage_has_no_finding():
    resource = CloudResource(
        id="bucket-002",
        provider="aws",
        resource_type="storage_bucket",
        name="private-bucket",
        region="af-south-1",
        properties={"public_access": False},
    )

    finding = check_public_storage_access(resource)

    assert finding is None


def test_storage_encryption_disabled():
    resource = CloudResource(
        id="bucket-003",
        provider="aws",
        resource_type="storage_bucket",
        name="unencrypted-bucket",
        region="af-south-1",
        properties={"encryption": False},
    )

    finding = check_storage_encryption(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE002"
    assert finding.severity == "HIGH"


def test_storage_encryption_enabled():
    resource = CloudResource(
        id="bucket-004",
        provider="aws",
        resource_type="storage_bucket",
        name="encrypted-bucket",
        region="af-south-1",
        properties={"encryption": True},
    )

    finding = check_storage_encryption(resource)

    assert finding is None


def test_missing_environment_tag():
    resource = CloudResource(
        id="bucket-005",
        provider="aws",
        resource_type="storage_bucket",
        name="untagged-bucket",
        region="af-south-1",
        tags={
            "Owner": "SecurityTeam",
            "Project": "CloudGuard",
        },
    )

    finding = check_environment_tag(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE003"
    assert finding.severity == "LOW"


def test_environment_tag_present():
    resource = CloudResource(
        id="bucket-006",
        provider="aws",
        resource_type="storage_bucket",
        name="tagged-bucket",
        region="af-south-1",
        tags={
            "Environment": "production",
        },
    )

    finding = check_environment_tag(resource)

    assert finding is None


def test_missing_encryption_configuration_has_no_finding():
    resource = CloudResource(
        id="bucket-003",
        provider="aws",
        resource_type="storage_bucket",
        name="unknown-encryption",
        region="af-south-1",
        properties={
            "public_access": False,
        },
        tags={"Environment": "test"},
    )

    finding = check_storage_encryption(resource)

    assert finding is None
