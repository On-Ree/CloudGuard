from cloudguard.models import CloudResource, Finding


def check_audit_logging_disabled(
    resource: CloudResource,
) -> Finding | None:
    """Detect cloud resources with explicitly disabled audit logging."""

    if resource.resource_type != "audit_logging":
        return None

    if not isinstance(resource.properties, dict):
        return None

    enabled = resource.properties.get("enabled")

    # Only report a confirmed disabled state.
    if enabled is not False:
        return None

    return Finding(
        rule_id="LOG001",
        resource_id=resource.id,
        title="Cloud audit logging disabled",
        severity="HIGH",
        description=(
            f"Audit logging is explicitly disabled for resource {resource.name}."
        ),
        recommendation=(
            "Enable audit logging to maintain records "
            "of cloud activities and support security investigations."
        ),
    )
