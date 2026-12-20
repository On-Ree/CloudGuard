from cloudguard.models import CloudResource, Finding


def check_azure_public_blob_access(
    resource: CloudResource,
) -> Finding | None:
    """Detect Azure Storage accounts that permit anonymous blob access."""

    if resource.properties.get("allow_blob_public_access") is not True:
        return None

    return Finding(
        rule_id="AZSTORAGE001",
        resource_id=resource.id,
        title="Anonymous blob access is enabled",
        severity="HIGH",
        description=(
            f"Azure Storage account {resource.name} permits anonymous blob access."
        ),
        recommendation=(
            "Disable anonymous blob access unless it is explicitly required "
            "and approved. Review existing containers for public access."
        ),
    )


def check_azure_unrestricted_network_access(
    resource: CloudResource,
) -> Finding | None:
    """Detect storage accounts allowing traffic from all network sources."""

    public_access = resource.properties.get("public_network_access")
    default_action = resource.properties.get("network_default_action")

    if public_access != "Enabled" or default_action != "Allow":
        return None

    return Finding(
        rule_id="AZSTORAGE002",
        resource_id=resource.id,
        title="Azure Storage network access is unrestricted",
        severity="HIGH",
        description=(
            f"Azure Storage account {resource.name} permits public network "
            "access and its network rule default action is Allow."
        ),
        recommendation=(
            "Disable public network access where possible. Otherwise, "
            "restrict access using approved virtual networks and IP rules."
        ),
    )


def check_azure_weak_tls(
    resource: CloudResource,
) -> Finding | None:
    """Detect Azure Storage accounts permitting TLS below version 1.2."""

    properties = resource.properties
    tls_version = properties.get("minimum_tls_version")
    tls_status = properties.get("minimum_tls_version_status")

    if tls_version in ("TLS1_0", "TLS1_1"):
        description = (
            f"Azure Storage account {resource.name} has minimum TLS "
            f"version {tls_version}."
        )
    elif tls_version is None and tls_status == "not_configured":
        description = (
            f"Azure Storage account {resource.name} has no explicitly "
            "configured minimum TLS version. Azure permits TLS 1.0 "
            "when this property is unset."
        )
    else:
        return None

    return Finding(
        rule_id="AZSTORAGE003",
        resource_id=resource.id,
        title="Azure Storage permits outdated TLS",
        severity="HIGH",
        description=description,
        recommendation=(
            "Explicitly configure the minimum supported TLS version as TLS 1.2."
        ),
    )


def check_azure_https_only_disabled(
    resource: CloudResource,
) -> Finding | None:
    """Detect Azure Storage accounts that do not enforce HTTPS."""

    if resource.properties.get("supports_https_traffic_only") is not False:
        return None

    return Finding(
        rule_id="AZSTORAGE004",
        resource_id=resource.id,
        title="Azure Storage does not enforce HTTPS",
        severity="HIGH",
        description=(
            f"Azure Storage account {resource.name} does not enforce "
            "HTTPS-only traffic."
        ),
        recommendation=("Enable secure transfer so clients must use HTTPS."),
    )


def check_azure_public_blob_evidence(
    resource: CloudResource,
) -> str | None:
    """Verify anonymous blob-access configuration evidence."""

    if type(resource.properties.get("allow_blob_public_access")) is not bool:
        return "Anonymous blob-access configuration is unavailable."

    return None


def check_azure_network_evidence(
    resource: CloudResource,
) -> str | None:
    """Verify public network and network-rule evidence."""

    public_access = resource.properties.get("public_network_access")

    if public_access not in ("Enabled", "Disabled"):
        return "Public network-access configuration is unavailable or invalid."

    # Disabled public network access takes precedence over network ACL rules.
    if public_access == "Disabled":
        return None

    if resource.properties.get("network_rule_set_status") != "available":
        return "Storage network-rule configuration could not be collected."

    if resource.properties.get("network_default_action") not in ("Allow", "Deny"):
        return "Storage network default action is unavailable or invalid."

    return None


def check_azure_tls_evidence(
    resource: CloudResource,
) -> str | None:
    """Verify minimum TLS evidence, including an explicitly unset property."""

    properties = resource.properties
    tls_version = properties.get("minimum_tls_version")
    tls_status = properties.get("minimum_tls_version_status")

    if tls_version in ("TLS1_0", "TLS1_1", "TLS1_2"):
        return None

    if tls_version is None and tls_status == "not_configured":
        # An unset Azure minimum TLS version permits TLS 1.0.
        # This is valid evidence of an insecure configuration.
        return None

    return "Minimum TLS version is unavailable or unsupported."


def check_azure_https_evidence(
    resource: CloudResource,
) -> str | None:
    """Verify HTTPS-only configuration evidence."""

    if type(resource.properties.get("supports_https_traffic_only")) is not bool:
        return "HTTPS-only configuration evidence is unavailable."

    return None
