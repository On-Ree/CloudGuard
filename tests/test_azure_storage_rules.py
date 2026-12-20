from cloudguard.models import AssessmentStatus, CloudResource
from cloudguard.scanner import scan_resources_detailed


def create_azure_resource(properties):
    return CloudResource(
        id="azure-storage-001",
        provider="azure",
        resource_type="azure_storage_account",
        name="cloudguardteststorage",
        region="eastus",
        properties=properties,
    )


def complete_properties():
    return {
        "allow_blob_public_access": False,
        "public_network_access": "Disabled",
        "network_default_action": "Deny",
        "network_rule_set_status": "available",
        "minimum_tls_version": "TLS1_2",
        "supports_https_traffic_only": True,
    }


def get_assessment(result, rule_id):
    return next(
        assessment for assessment in result.assessments if assessment.rule_id == rule_id
    )


def test_compliant_azure_storage_account_passes_all_rules():
    resource = create_azure_resource(complete_properties())

    result = scan_resources_detailed([resource])

    assert result.findings == []
    assert len(result.assessments) == 4
    assert all(item.status == AssessmentStatus.PASS for item in result.assessments)


def test_anonymous_blob_access_produces_finding():
    properties = complete_properties()
    properties["allow_blob_public_access"] = True

    result = scan_resources_detailed([create_azure_resource(properties)])

    assert [finding.rule_id for finding in result.findings] == ["AZSTORAGE001"]
    assert get_assessment(result, "AZSTORAGE001").status == AssessmentStatus.FAIL


def test_unrestricted_network_access_produces_finding():
    properties = complete_properties()
    properties["public_network_access"] = "Enabled"
    properties["network_default_action"] = "Allow"

    result = scan_resources_detailed([create_azure_resource(properties)])

    assert "AZSTORAGE002" in [finding.rule_id for finding in result.findings]
    assert get_assessment(result, "AZSTORAGE002").status == AssessmentStatus.FAIL


def test_public_network_with_deny_default_action_does_not_fail():
    properties = complete_properties()
    properties["public_network_access"] = "Enabled"
    properties["network_default_action"] = "Deny"

    result = scan_resources_detailed([create_azure_resource(properties)])

    assert "AZSTORAGE002" not in [finding.rule_id for finding in result.findings]
    assert get_assessment(result, "AZSTORAGE002").status == AssessmentStatus.PASS


def test_disabled_public_network_does_not_require_network_acl_evidence():
    properties = complete_properties()
    properties["network_rule_set_status"] = "unavailable"
    properties["network_default_action"] = None

    result = scan_resources_detailed([create_azure_resource(properties)])

    assert get_assessment(result, "AZSTORAGE002").status == AssessmentStatus.PASS


def test_weak_tls_produces_finding():
    properties = complete_properties()
    properties["minimum_tls_version"] = "TLS1_0"

    result = scan_resources_detailed([create_azure_resource(properties)])

    assert "AZSTORAGE003" in [finding.rule_id for finding in result.findings]
    assert get_assessment(result, "AZSTORAGE003").status == AssessmentStatus.FAIL


def test_tls_1_1_produces_finding():
    properties = complete_properties()
    properties["minimum_tls_version"] = "TLS1_1"

    result = scan_resources_detailed([create_azure_resource(properties)])

    assert "AZSTORAGE003" in [finding.rule_id for finding in result.findings]


def test_unconfigured_minimum_tls_produces_finding():
    properties = complete_properties()
    properties["minimum_tls_version"] = None
    properties["minimum_tls_version_status"] = "not_configured"

    result = scan_resources_detailed([create_azure_resource(properties)])

    assert "AZSTORAGE003" in [finding.rule_id for finding in result.findings]
    assert get_assessment(result, "AZSTORAGE003").status == AssessmentStatus.FAIL


def test_unavailable_tls_evidence_is_not_assessed():
    properties = complete_properties()
    properties["minimum_tls_version"] = None
    properties["minimum_tls_version_status"] = "unavailable"

    result = scan_resources_detailed([create_azure_resource(properties)])

    assert "AZSTORAGE003" not in [finding.rule_id for finding in result.findings]
    assert get_assessment(result, "AZSTORAGE003").status == (
        AssessmentStatus.NOT_ASSESSED
    )


def test_disabled_https_only_produces_finding():
    properties = complete_properties()
    properties["supports_https_traffic_only"] = False

    result = scan_resources_detailed([create_azure_resource(properties)])

    assert "AZSTORAGE004" in [finding.rule_id for finding in result.findings]
    assert get_assessment(result, "AZSTORAGE004").status == AssessmentStatus.FAIL


def test_missing_azure_evidence_produces_not_assessed():
    result = scan_resources_detailed([create_azure_resource({})])

    assert result.findings == []
    assert len(result.assessments) == 4

    assert all(
        item.status == AssessmentStatus.NOT_ASSESSED for item in result.assessments
    )


def test_detected_azure_finding_takes_precedence_over_missing_evidence():
    properties = complete_properties()
    properties["allow_blob_public_access"] = True
    properties["minimum_tls_version"] = None

    result = scan_resources_detailed([create_azure_resource(properties)])

    assert get_assessment(result, "AZSTORAGE001").status == AssessmentStatus.FAIL
    assert get_assessment(result, "AZSTORAGE003").status == (
        AssessmentStatus.NOT_ASSESSED
    )


def test_aws_storage_rules_are_not_applied_to_azure_resources():
    resource = create_azure_resource(
        {
            "allow_blob_public_access": False,
            "public_network_access": "Disabled",
            "network_default_action": "Deny",
            "network_rule_set_status": "available",
            "minimum_tls_version": "TLS1_2",
            "supports_https_traffic_only": True,
            "public_acl_details": [{"grantee": "AllUsers", "permission": "READ"}],
        }
    )

    result = scan_resources_detailed([resource])

    rule_ids = {item.rule_id for item in result.assessments}

    assert rule_ids == {
        "AZSTORAGE001",
        "AZSTORAGE002",
        "AZSTORAGE003",
        "AZSTORAGE004",
    }
    assert "STORAGE004" not in rule_ids
