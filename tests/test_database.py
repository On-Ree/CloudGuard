from cloudguard.models import CloudResource, Finding
from cloudguard.rules.database import (
    check_public_database_access,
)


def create_database_resource(
    public_access=True,
    resource_type="database",
):
    return CloudResource(
        id="db-test-001",
        provider="aws",
        resource_type=resource_type,
        name="production-database",
        region="af-south-1",
        properties={
            "public_access": public_access,
        },
    )


# DB001 TESTS


def test_public_database_access_detected():
    resource = create_database_resource(public_access=True)

    finding = check_public_database_access(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "DB001"
    assert finding.severity == "CRITICAL"
    assert finding.resource_id == resource.id


def test_private_database_has_no_finding():
    resource = create_database_resource(public_access=False)

    finding = check_public_database_access(resource)

    assert finding is None


def test_missing_public_access_configuration_has_no_finding():
    resource = create_database_resource()
    del resource.properties["public_access"]

    finding = check_public_database_access(resource)

    assert finding is None


def test_none_public_access_configuration_has_no_finding():
    resource = create_database_resource(public_access=None)

    finding = check_public_database_access(resource)

    assert finding is None


def test_string_public_access_configuration_has_no_finding():
    resource = create_database_resource(public_access="True")

    finding = check_public_database_access(resource)

    assert finding is None


def test_numeric_public_access_configuration_has_no_finding():
    resource = create_database_resource(public_access=1)

    finding = check_public_database_access(resource)

    assert finding is None


def test_non_dictionary_properties_are_ignored():
    resource = create_database_resource()
    resource.properties = None

    finding = check_public_database_access(resource)

    assert finding is None


def test_non_database_resource_is_ignored():
    resource = create_database_resource(
        public_access=True,
        resource_type="storage_bucket",
    )

    finding = check_public_database_access(resource)

    assert finding is None
