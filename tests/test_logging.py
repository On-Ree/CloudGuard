from cloudguard.models import CloudResource, Finding
from cloudguard.rules.logging import (
    check_audit_logging_disabled,
)


def create_logging_resource(
    enabled=False,
    resource_type="audit_logging",
):
    return CloudResource(
        id="log-test-001",
        provider="aws",
        resource_type=resource_type,
        name="cloud-audit-logs",
        region="af-south-1",
        properties={
            "enabled": enabled,
        },
    )


# LOG001 TESTS


def test_audit_logging_disabled_detected():
    resource = create_logging_resource(enabled=False)

    finding = check_audit_logging_disabled(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "LOG001"
    assert finding.severity == "HIGH"
    assert finding.resource_id == resource.id


def test_audit_logging_enabled_has_no_finding():
    resource = create_logging_resource(enabled=True)

    finding = check_audit_logging_disabled(resource)

    assert finding is None


def test_missing_logging_configuration_has_no_finding():
    resource = create_logging_resource()
    del resource.properties["enabled"]

    finding = check_audit_logging_disabled(resource)

    assert finding is None


def test_none_logging_configuration_has_no_finding():
    resource = create_logging_resource()
    resource.properties["enabled"] = None

    finding = check_audit_logging_disabled(resource)

    assert finding is None


def test_invalid_string_logging_configuration_has_no_finding():
    resource = create_logging_resource(enabled="False")

    finding = check_audit_logging_disabled(resource)

    assert finding is None


def test_numeric_logging_configuration_has_no_finding():
    resource = create_logging_resource(enabled=0)

    finding = check_audit_logging_disabled(resource)

    assert finding is None


def test_non_dictionary_properties_are_ignored():
    resource = create_logging_resource()
    resource.properties = None

    finding = check_audit_logging_disabled(resource)

    assert finding is None


def test_non_logging_resource_is_ignored():
    resource = create_logging_resource(
        enabled=False,
        resource_type="storage_bucket",
    )

    finding = check_audit_logging_disabled(resource)

    assert finding is None
