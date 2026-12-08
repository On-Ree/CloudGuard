from cloudguard.models import CloudResource, Finding


def check_public_storage_access(
    resource: CloudResource,
) -> Finding | None:

    if resource.resource_type != "storage_bucket":
        return None

    public_access = resource.properties.get("public_access")

    if public_access is True:
        return Finding(
            rule_id="STORAGE001",
            resource_id=resource.id,
            title="Public storage access enabled",
            severity="CRITICAL",
            description=(
                f"Storage resource {resource.name} is configured for public access."
            ),
            recommendation=(
                "Review access policies and restrict public access where unnecessary."
            ),
        )

    return None


def check_storage_encryption(
    resource: CloudResource,
) -> Finding | None:

    if resource.resource_type != "storage_bucket":
        return None

    encryption = resource.properties.get("encryption")

    # Only report a confirmed disabled encryption setting.
    if encryption is False:
        return Finding(
            rule_id="STORAGE002",
            resource_id=resource.id,
            title="Storage encryption disabled",
            severity="HIGH",
            description=(
                f"Storage resource {resource.name} has encryption explicitly disabled."
            ),
            recommendation=("Enable encryption at rest for the storage bucket."),
        )

    return None


def check_environment_tag(
    resource: CloudResource,
) -> Finding | None:

    if resource.resource_type != "storage_bucket":
        return None

    environment = resource.tags.get("Environment")

    if not environment:
        return Finding(
            rule_id="STORAGE003",
            resource_id=resource.id,
            title="Missing Environment Tag",
            severity="LOW",
            description=(
                f"Storage resource {resource.name} does not have an Environment tag."
            ),
            recommendation=(
                "Add an Environment tag such as production, development, or testing."
            ),
        )

    return None
