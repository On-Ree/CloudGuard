import pytest

from cloudguard.models import CloudResource, Finding
from cloudguard.rules.storage import (
    check_broad_storage_acl_access,
    check_environment_tag,
    check_public_storage_access,
    check_storage_encryption,
)


def create_storage_resource(
    properties=None,
    tags=None,
    resource_type="storage_bucket",
):
    return CloudResource(
        id="bucket-001",
        provider="aws",
        resource_type=resource_type,
        name="test-bucket",
        region="af-south-1",
        properties=properties or {},
        tags=tags or {},
    )


def create_acl_resource(
    grantee="AllUsers",
    permission="READ",
    block_public_access=None,
):
    return create_storage_resource(
        properties={
            "public_acl_details": [
                {
                    "grantee": grantee,
                    "permission": permission,
                }
            ],
            "block_public_access": block_public_access,
        }
    )


def test_public_storage_access_detected():
    resource = create_storage_resource(properties={"public_access": True})

    finding = check_public_storage_access(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE001"
    assert finding.severity == "CRITICAL"


def test_private_storage_has_no_finding():
    resource = create_storage_resource(
        properties={"public_access": False},
        tags={"Environment": "test"},
    )

    finding = check_public_storage_access(resource)

    assert finding is None


def test_storage_encryption_disabled():
    resource = create_storage_resource(properties={"encryption": False})

    finding = check_storage_encryption(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE002"
    assert finding.severity == "HIGH"


def test_storage_encryption_enabled():
    resource = create_storage_resource(properties={"encryption": True})

    finding = check_storage_encryption(resource)

    assert finding is None


def test_missing_environment_tag():
    resource = create_storage_resource(
        tags={
            "Owner": "SecurityTeam",
            "Project": "CloudGuard",
        }
    )

    finding = check_environment_tag(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE003"
    assert finding.severity == "LOW"


def test_environment_tag_present():
    resource = create_storage_resource(tags={"Environment": "production"})

    finding = check_environment_tag(resource)

    assert finding is None


def test_missing_encryption_configuration_has_no_finding():
    resource = create_storage_resource(
        properties={"public_access": False},
        tags={"Environment": "test"},
    )

    finding = check_storage_encryption(resource)

    assert finding is None


@pytest.mark.parametrize(
    ("grantee", "permission", "expected_severity"),
    [
        ("AllUsers", "READ", "HIGH"),
        ("AllUsers", "WRITE", "CRITICAL"),
        ("AuthenticatedUsers", "READ", "MEDIUM"),
        ("AuthenticatedUsers", "WRITE", "HIGH"),
    ],
)
def test_broad_acl_grants_generate_findings(
    grantee,
    permission,
    expected_severity,
):
    resource = create_acl_resource(
        grantee=grantee,
        permission=permission,
        block_public_access={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )

    finding = check_broad_storage_acl_access(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE004"
    assert finding.severity == expected_severity


def test_ignore_public_acls_suppresses_acl_finding():
    resource = create_acl_resource(
        grantee="AllUsers",
        permission="READ",
        block_public_access={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )

    finding = check_broad_storage_acl_access(resource)

    assert finding is None


def test_block_public_acls_does_not_suppress_existing_acl_finding():
    resource = create_acl_resource(
        grantee="AllUsers",
        permission="WRITE",
        block_public_access={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )

    finding = check_broad_storage_acl_access(resource)

    assert isinstance(finding, Finding)
    assert finding.severity == "CRITICAL"
    assert "does not neutralize existing ACL grants" in finding.description


def test_acl_finding_reports_unknown_effective_access():
    resource = create_acl_resource(
        grantee="AllUsers",
        permission="READ",
        block_public_access=None,
    )

    finding = check_broad_storage_acl_access(resource)

    assert isinstance(finding, Finding)
    assert "effective impact" in finding.description


def test_empty_acl_details_generate_no_finding():
    resource = create_storage_resource(
        properties={
            "public_acl_details": [],
            "block_public_access": {},
        }
    )

    finding = check_broad_storage_acl_access(resource)

    assert finding is None


def test_unavailable_acl_details_generate_no_finding():
    resource = create_storage_resource(
        properties={
            "public_acl_details": None,
            "block_public_access": None,
        }
    )

    finding = check_broad_storage_acl_access(resource)

    assert finding is None


def test_acl_rule_ignores_non_storage_resources():
    resource = create_storage_resource(
        properties={
            "public_acl_details": [
                {
                    "grantee": "AllUsers",
                    "permission": "READ",
                }
            ]
        },
        resource_type="database",
    )

    finding = check_broad_storage_acl_access(resource)

    assert finding is None


def test_unknown_acl_permission_is_not_treated_as_safe():
    resource = create_acl_resource(
        grantee="AllUsers",
        permission="UNEXPECTED_PERMISSION",
        block_public_access={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
        },
    )

    finding = check_broad_storage_acl_access(resource)

    assert isinstance(finding, Finding)
    assert finding.severity == "HIGH"


def test_structured_storage_encryption_disabled():
    resource = create_storage_resource(
        properties={
            "encryption": {
                "new_object_default": {
                    "status": "disabled",
                },
                "existing_objects": {
                    "status": "not_assessed",
                },
            }
        }
    )

    finding = check_storage_encryption(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE002"
    assert finding.severity == "HIGH"
    assert "default encryption" in finding.description


def test_structured_storage_encryption_enabled():
    resource = create_storage_resource(
        properties={
            "encryption": {
                "new_object_default": {
                    "status": "enabled",
                },
                "existing_objects": {
                    "status": "not_assessed",
                },
            }
        }
    )

    finding = check_storage_encryption(resource)

    assert finding is None


@pytest.mark.parametrize(
    "status",
    ["unknown", "unavailable", "not_assessed"],
)
def test_unknown_encryption_status_does_not_generate_finding(status):
    resource = create_storage_resource(
        properties={
            "encryption": {
                "new_object_default": {
                    "status": status,
                },
                "existing_objects": {
                    "status": "not_assessed",
                },
            }
        }
    )

    finding = check_storage_encryption(resource)

    assert finding is None


def test_unassessed_existing_objects_do_not_generate_finding():
    resource = create_storage_resource(
        properties={
            "encryption": {
                "new_object_default": {
                    "status": "enabled",
                },
                "existing_objects": {
                    "status": "not_assessed",
                },
            }
        }
    )

    finding = check_storage_encryption(resource)

    assert finding is None


def test_malformed_structured_encryption_evidence_does_not_generate_finding():
    resource = create_storage_resource(
        properties={
            "encryption": {
                "new_object_default": None,
                "existing_objects": {
                    "status": "not_assessed",
                },
            }
        }
    )

    finding = check_storage_encryption(resource)

    assert finding is None


def test_unavailable_tag_collection_does_not_generate_missing_tag_finding():
    resource = create_storage_resource(
        properties={
            "tag_collection_status": "unavailable",
        },
        tags={},
    )

    finding = check_environment_tag(resource)

    assert finding is None
