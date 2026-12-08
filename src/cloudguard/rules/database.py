from cloudguard.models import CloudResource, Finding


def check_public_database_access(
    resource: CloudResource,
) -> Finding | None:
    """Detect databases explicitly configured for public access."""

    if resource.resource_type != "database":
        return None

    if not isinstance(resource.properties, dict):
        return None

    public_access = resource.properties.get("public_access")

    # Only report confirmed public accessibility.
    if public_access is not True:
        return None

    return Finding(
        rule_id="DB001",
        resource_id=resource.id,
        title="Publicly accessible database",
        severity="CRITICAL",
        description=(
            f"Database {resource.name} is explicitly configured for public access."
        ),
        recommendation=(
            "Disable public accessibility unless there is "
            "a justified business requirement. Restrict "
            "database access to trusted networks."
        ),
    )
