import pytest

from cloudguard.models import AssessmentStatus, CloudResource
from cloudguard.scanner import scan_resources, scan_resources_detailed


def create_detailed_resource(resource_type, properties, tags=None):
    """Create a resource for detailed scanner tests."""

    return CloudResource(
        id="test-resource-001",
        provider="aws",
        resource_type=resource_type,
        name="assessment-test-resource",
        region="af-south-1",
        properties=properties,
        tags=tags or {},
    )


def get_assessment(result, rule_id):
    """Retrieve an assessment by its rule ID."""

    return next(
        assessment for assessment in result.assessments if assessment.rule_id == rule_id
    )


# EXISTING SCANNER TESTS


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


# DETAILED ASSESSMENT TESTS


def test_complete_storage_evidence_produces_pass_assessments():
    bucket = create_detailed_resource(
        "storage_bucket",
        {
            "public_access": False,
            "encryption": True,
            "tag_collection_status": "available",
            "public_acl_details": [],
        },
        tags={"Environment": "testing"},
    )

    result = scan_resources_detailed([bucket])

    assert result.findings == []
    assert len(result.assessments) == 4

    assert all(
        assessment.status == AssessmentStatus.PASS for assessment in result.assessments
    )


def test_unavailable_storage_evidence_produces_not_assessed():
    bucket = create_detailed_resource(
        "storage_bucket",
        {
            "public_access": None,
            "encryption": {
                "new_object_default": {
                    "status": "not_assessed",
                }
            },
            "tag_collection_status": "unavailable",
            "public_acl_details": None,
        },
    )

    result = scan_resources_detailed([bucket])

    assert result.findings == []
    assert len(result.assessments) == 4

    assert all(
        assessment.status == AssessmentStatus.NOT_ASSESSED
        for assessment in result.assessments
    )

    assert all(assessment.reason for assessment in result.assessments)


def test_public_database_produces_fail_assessment():
    database = create_detailed_resource(
        "database",
        {"public_access": True},
    )

    result = scan_resources_detailed([database])

    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "DB001"

    assessment = get_assessment(result, "DB001")

    assert assessment.status == AssessmentStatus.FAIL


def test_missing_database_evidence_produces_not_assessed():
    database = create_detailed_resource(
        "database",
        {},
    )

    result = scan_resources_detailed([database])

    assessment = get_assessment(result, "DB001")

    assert assessment.status == AssessmentStatus.NOT_ASSESSED
    assert assessment.reason is not None


def test_missing_iam_policy_evidence_produces_not_assessed():
    policy = create_detailed_resource(
        "iam_policy",
        {"actions": ["s3:GetObject"]},
    )

    result = scan_resources_detailed([policy])

    assert len(result.assessments) == 2

    assert all(
        assessment.status == AssessmentStatus.NOT_ASSESSED
        for assessment in result.assessments
    )


def test_missing_network_rules_produce_not_assessed():
    security_group = create_detailed_resource(
        "security_group",
        {},
    )

    result = scan_resources_detailed([security_group])

    assert len(result.assessments) == 2

    assert all(
        assessment.status == AssessmentStatus.NOT_ASSESSED
        for assessment in result.assessments
    )


def test_empty_network_rules_produce_pass_assessments():
    security_group = create_detailed_resource(
        "security_group",
        {"inbound_rules": []},
    )

    result = scan_resources_detailed([security_group])

    assert result.findings == []

    assert all(
        assessment.status == AssessmentStatus.PASS for assessment in result.assessments
    )


def test_missing_audit_logging_evidence_produces_not_assessed():
    logging_resource = create_detailed_resource(
        "audit_logging",
        {},
    )

    result = scan_resources_detailed([logging_resource])

    assessment = get_assessment(result, "LOG001")

    assert assessment.status == AssessmentStatus.NOT_ASSESSED
    assert assessment.reason is not None


def test_original_scanner_interface_still_returns_findings():
    database = create_detailed_resource(
        "database",
        {"public_access": True},
    )

    findings = scan_resources([database])

    assert isinstance(findings, list)
    assert len(findings) == 1
    assert findings[0].rule_id == "DB001"


def test_detected_network_exposure_remains_fail_with_incomplete_evidence():
    security_group = create_detailed_resource(
        "security_group",
        {
            "inbound_rules": [
                "malformed-rule",
                {
                    "source": "0.0.0.0/0",
                    "port": 22,
                },
            ],
        },
    )

    result = scan_resources_detailed([security_group])

    for rule_id in ("NET001", "NET002"):
        assessment = get_assessment(result, rule_id)

        assert assessment.status == AssessmentStatus.FAIL
        assert assessment.reason is not None

    assert {finding.rule_id for finding in result.findings} == {
        "NET001",
        "NET002",
    }


# UNSUPPORTED RESOURCE TYPE TESTS


def test_unsupported_resource_type_produces_not_assessed():
    resource = create_detailed_resource(
        "unregistered_resource",
        {},
    )

    result = scan_resources_detailed([resource])

    assert result.findings == []
    assert len(result.assessments) == 1

    assessment = result.assessments[0]

    assert assessment.rule_id == "RESOURCE_TYPE_UNSUPPORTED"
    assert assessment.resource_id == resource.id
    assert assessment.status == AssessmentStatus.NOT_ASSESSED
    assert "unregistered_resource" in assessment.reason
    assert "aws" in assessment.reason


def test_unsupported_resource_type_does_not_create_security_finding():
    resource = create_detailed_resource(
        "unregistered_resource",
        {"public_access": True},
    )

    findings = scan_resources([resource])

    assert findings == []


def test_supported_and_unsupported_resources_are_both_assessed():
    database = create_detailed_resource(
        "database",
        {"public_access": False},
    )

    unsupported = create_detailed_resource(
        "unregistered_resource",
        {},
    )

    result = scan_resources_detailed([database, unsupported])

    assert result.findings == []
    assert len(result.assessments) == 2

    database_assessment = get_assessment(result, "DB001")
    unsupported_assessment = get_assessment(
        result,
        "RESOURCE_TYPE_UNSUPPORTED",
    )

    assert database_assessment.resource_id == database.id
    assert database_assessment.status == AssessmentStatus.PASS

    assert unsupported_assessment.resource_id == unsupported.id
    assert unsupported_assessment.status == AssessmentStatus.NOT_ASSESSED
