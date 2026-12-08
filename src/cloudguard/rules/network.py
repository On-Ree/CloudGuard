import ipaddress

from cloudguard.models import CloudResource, Finding

MANAGEMENT_PORTS = {
    22: "SSH",
    3389: "Remote Desktop",
}


def _get_inbound_rules(
    resource: CloudResource,
) -> list[dict]:
    """Return valid inbound rule dictionaries."""

    if resource.resource_type != "security_group":
        return []

    if not isinstance(resource.properties, dict):
        return []

    inbound_rules = resource.properties.get("inbound_rules", [])

    if not isinstance(inbound_rules, list):
        return []

    return [rule for rule in inbound_rules if isinstance(rule, dict)]


def _is_unrestricted_source(source: object) -> bool:
    """Check whether an IP address or network allows all addresses."""

    if not isinstance(source, str) or not source.strip():
        return False

    try:
        network = ipaddress.ip_network(source.strip(), strict=False)
    except ValueError:
        return False

    return network.prefixlen == 0


def check_unrestricted_inbound_access(
    resource: CloudResource,
) -> Finding | None:
    """Detect security groups allowing inbound traffic from anywhere."""

    inbound_rules = _get_inbound_rules(resource)

    for rule in inbound_rules:
        source = rule.get("source")

        if _is_unrestricted_source(source):
            return Finding(
                rule_id="NET001",
                resource_id=resource.id,
                title="Unrestricted inbound access",
                severity="HIGH",
                description=(
                    f"Security group {resource.name} "
                    "allows inbound traffic from any IPv4 "
                    "or IPv6 address."
                ),
                recommendation=(
                    "Restrict inbound access to trusted "
                    "IP addresses and required sources."
                ),
            )

    return None


def check_exposed_management_services(
    resource: CloudResource,
) -> Finding | None:
    """Detect publicly accessible SSH and Remote Desktop services."""

    inbound_rules = _get_inbound_rules(resource)

    for rule in inbound_rules:
        source = rule.get("source")
        port = rule.get("port")

        # Reject strings, floats, booleans, and invalid port numbers.
        if type(port) is not int or not 1 <= port <= 65535:
            continue

        if not _is_unrestricted_source(source):
            continue

        if port not in MANAGEMENT_PORTS:
            continue

        service = MANAGEMENT_PORTS[port]

        return Finding(
            rule_id="NET002",
            resource_id=resource.id,
            title="Exposed management service",
            severity="HIGH",
            description=(
                f"Security group {resource.name} "
                f"allows unrestricted access to {service}."
            ),
            recommendation=(
                "Restrict management access to trusted administrative networks."
            ),
        )

    return None
