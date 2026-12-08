from cloudguard.models import CloudResource
from cloudguard.rules.network import (
    check_exposed_management_services,
    check_unrestricted_inbound_access,
)


def create_security_group(inbound_rules=None):
    return CloudResource(
        id="sg-test-001",
        provider="aws",
        resource_type="security_group",
        name="test-security-group",
        region="af-south-1",
        properties={
            "inbound_rules": (inbound_rules if inbound_rules is not None else []),
        },
    )


# NET001 TESTS


def test_unrestricted_ipv4_access_detected():
    resource = create_security_group([{"source": "0.0.0.0/0", "port": 443}])

    finding = check_unrestricted_inbound_access(resource)

    assert finding is not None
    assert finding.rule_id == "NET001"
    assert finding.severity == "HIGH"


def test_unrestricted_ipv6_access_detected():
    resource = create_security_group([{"source": "::/0", "port": 443}])

    finding = check_unrestricted_inbound_access(resource)

    assert finding is not None
    assert finding.rule_id == "NET001"


def test_noncanonical_ipv4_zero_prefix_detected():
    resource = create_security_group([{"source": "192.168.1.10/0"}])

    assert check_unrestricted_inbound_access(resource) is not None


def test_restricted_ipv4_source_not_flagged():
    resource = create_security_group([{"source": "192.168.1.0/24", "port": 443}])

    assert check_unrestricted_inbound_access(resource) is None


def test_restricted_ipv6_source_not_flagged():
    resource = create_security_group([{"source": "2001:db8::/32", "port": 443}])

    assert check_unrestricted_inbound_access(resource) is None


def test_empty_inbound_rules_not_flagged():
    resource = create_security_group([])

    assert check_unrestricted_inbound_access(resource) is None


def test_missing_inbound_rules_not_flagged():
    resource = create_security_group()
    del resource.properties["inbound_rules"]

    assert check_unrestricted_inbound_access(resource) is None


def test_invalid_source_not_flagged():
    resource = create_security_group([{"source": "not-an-ip-address", "port": 443}])

    assert check_unrestricted_inbound_access(resource) is None


def test_missing_source_not_flagged():
    resource = create_security_group([{"port": 443}])

    assert check_unrestricted_inbound_access(resource) is None


def test_non_string_source_not_flagged():
    resource = create_security_group([{"source": 123}])

    assert check_unrestricted_inbound_access(resource) is None


def test_non_dictionary_rule_is_ignored():
    resource = create_security_group(
        [
            "invalid-rule",
            {"source": "0.0.0.0/0", "port": 443},
        ]
    )

    finding = check_unrestricted_inbound_access(resource)

    assert finding is not None
    assert finding.rule_id == "NET001"


def test_non_list_inbound_rules_are_ignored():
    resource = create_security_group("invalid-rules")

    assert check_unrestricted_inbound_access(resource) is None


def test_non_security_group_resource_is_ignored():
    resource = create_security_group([{"source": "0.0.0.0/0", "port": 443}])
    resource.resource_type = "storage_bucket"

    assert check_unrestricted_inbound_access(resource) is None


# NET002 TESTS


def test_public_ssh_access_detected():
    resource = create_security_group([{"source": "0.0.0.0/0", "port": 22}])

    finding = check_exposed_management_services(resource)

    assert finding is not None
    assert finding.rule_id == "NET002"


def test_public_rdp_access_detected():
    resource = create_security_group([{"source": "0.0.0.0/0", "port": 3389}])

    finding = check_exposed_management_services(resource)

    assert finding is not None
    assert finding.rule_id == "NET002"


def test_public_ipv6_ssh_access_detected():
    resource = create_security_group([{"source": "::/0", "port": 22}])

    finding = check_exposed_management_services(resource)

    assert finding is not None
    assert finding.rule_id == "NET002"


def test_public_ipv6_rdp_access_detected():
    resource = create_security_group([{"source": "::/0", "port": 3389}])

    finding = check_exposed_management_services(resource)

    assert finding is not None
    assert finding.rule_id == "NET002"


def test_public_https_access_not_flagged_as_management():
    resource = create_security_group([{"source": "0.0.0.0/0", "port": 443}])

    assert check_exposed_management_services(resource) is None


def test_restricted_ssh_access_not_flagged():
    resource = create_security_group([{"source": "192.168.1.0/24", "port": 22}])

    assert check_exposed_management_services(resource) is None


def test_restricted_rdp_access_not_flagged():
    resource = create_security_group([{"source": "10.0.0.0/8", "port": 3389}])

    assert check_exposed_management_services(resource) is None


def test_invalid_port_not_flagged():
    resource = create_security_group([{"source": "0.0.0.0/0", "port": "22"}])

    assert check_exposed_management_services(resource) is None


def test_out_of_range_port_not_flagged():
    resource = create_security_group([{"source": "0.0.0.0/0", "port": 70000}])

    assert check_exposed_management_services(resource) is None


def test_boolean_port_not_flagged():
    resource = create_security_group([{"source": "0.0.0.0/0", "port": True}])

    assert check_exposed_management_services(resource) is None


def test_missing_port_not_flagged():
    resource = create_security_group([{"source": "0.0.0.0/0"}])

    assert check_exposed_management_services(resource) is None


def test_zero_port_not_flagged():
    resource = create_security_group([{"source": "0.0.0.0/0", "port": 0}])

    assert check_exposed_management_services(resource) is None


def test_float_port_not_flagged():
    resource = create_security_group([{"source": "0.0.0.0/0", "port": 22.0}])

    assert check_exposed_management_services(resource) is None


def test_non_dictionary_rule_does_not_crash():
    resource = create_security_group(
        [
            None,
            {"source": "::/0", "port": 22},
        ]
    )

    finding = check_exposed_management_services(resource)

    assert finding is not None
    assert finding.rule_id == "NET002"


def test_non_list_inbound_rules_ignored_by_net002():
    resource = create_security_group("invalid-rules")

    assert check_exposed_management_services(resource) is None


def test_non_security_group_resource_is_ignored_by_net002():
    resource = create_security_group([{"source": "0.0.0.0/0", "port": 22}])
    resource.resource_type = "storage_bucket"

    assert check_exposed_management_services(resource) is None
