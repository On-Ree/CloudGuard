import pytest

from cloudguard.models import CloudResource
from cloudguard.scanner import scan_resources


def test_scanner_collects_findings_from_multiple_resources():
    bucket = CloudResource(
        id="bucket-001",
        provider="aws",
        resource_type="storage_bucket",
        name="public-bucket",
        region="af-south-1",
        properties={
            "public_access": True,
            "encryption": True,
        },
        tags={"Environment": "test"},
    )

    database = CloudResource(
        id="database-001",
        provider="aws",
        resource_type="database",
        name="public-database",
        region="af-south-1",
        properties={"public_access": True},
    )

    findings = scan_resources([bucket, database])

    rule_ids = [finding.rule_id for finding in findings]

    assert "STORAGE001" in rule_ids
    assert "DB001" in rule_ids
    assert len(findings) == 2


def test_scanner_detects_broad_storage_acl_permissions():
    bucket = CloudResource(
        id="bucket-003",
        provider="aws",
        resource_type="storage_bucket",
        name="broad-acl-bucket",
        region="af-south-1",
        properties={
            "public_acl_details": [
                {
                    "grantee": "AllUsers",
                    "permission": "READ",
                }
            ],
            "block_public_access": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
        },
        tags={"Environment": "test"},
    )

    findings = scan_resources([bucket])

    acl_findings = [finding for finding in findings if finding.rule_id == "STORAGE004"]

    assert len(acl_findings) == 1
    assert acl_findings[0].severity == "HIGH"


def test_scanner_returns_empty_list_for_compliant_resources():
    bucket = CloudResource(
        id="bucket-002",
        provider="aws",
        resource_type="storage_bucket",
        name="private-bucket",
        region="af-south-1",
        properties={
            "public_access": False,
            "encryption": True,
        },
        tags={"Environment": "test"},
    )

    database = CloudResource(
        id="database-002",
        provider="aws",
        resource_type="database",
        name="private-database",
        region="af-south-1",
        properties={"public_access": False},
    )

    findings = scan_resources([bucket, database])

    assert findings == []


def test_scanner_handles_empty_resource_list():
    findings = scan_resources([])

    assert findings == []


def test_scanner_rejects_non_list_input():
    with pytest.raises(TypeError, match="list"):
        scan_resources("invalid-resources")


def test_scanner_rejects_invalid_resource_objects():
    with pytest.raises(TypeError, match="CloudResource"):
        scan_resources(["not-a-resource"])
