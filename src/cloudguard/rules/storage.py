from cloudguard.models import CloudResource, Finding

ACL_GRANT_SEVERITY = {
    "AllUsers": {
        "READ": "HIGH",
        "WRITE": "CRITICAL",
        "READ_ACP": "MEDIUM",
        "WRITE_ACP": "HIGH",
        "FULL_CONTROL": "CRITICAL",
    },
    "AuthenticatedUsers": {
        "READ": "MEDIUM",
        "WRITE": "HIGH",
        "READ_ACP": "LOW",
        "WRITE_ACP": "MEDIUM",
        "FULL_CONTROL": "HIGH",
    },
}

SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def check_public_storage_access(
    resource: CloudResource,
) -> Finding | None:
    """Detect storage buckets configured for public access."""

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
    """Detect storage resources with explicitly disabled default encryption."""

    if resource.resource_type != "storage_bucket":
        return None

    encryption = resource.properties.get("encryption")

    # Preserve compatibility with existing JSON fixtures and input files.
    encryption_disabled = encryption is False

    # Interpret structured encryption evidence from cloud collectors.
    if isinstance(encryption, dict):
        new_object_default = encryption.get("new_object_default")

        if isinstance(new_object_default, dict):
            encryption_disabled = new_object_default.get("status") == "disabled"

    if not encryption_disabled:
        return None

    return Finding(
        rule_id="STORAGE002",
        resource_id=resource.id,
        title="Storage encryption disabled",
        severity="HIGH",
        description=(
            f"Storage resource {resource.name} has its default encryption "
            "explicitly disabled."
        ),
        recommendation="Enable encryption at rest for the storage bucket.",
    )


def check_environment_tag(
    resource: CloudResource,
) -> Finding | None:
    """Detect storage buckets without an Environment tag."""

    if resource.resource_type != "storage_bucket":
        return None

    # Do not report missing tags when collection was unsuccessful.
    tag_collection_status = resource.properties.get(
        "tag_collection_status",
        "available",
    )

    if tag_collection_status != "available":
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


def _get_acl_grant_severity(grantee: str, permission: str) -> str:
    """Return the proposed severity for a broad ACL grant."""

    group_severities = ACL_GRANT_SEVERITY[grantee]

    if permission in group_severities:
        return group_severities[permission]

    # Unknown permissions should not silently be treated as safe.
    if grantee == "AllUsers":
        return "HIGH"

    return "MEDIUM"


def check_broad_storage_acl_access(
    resource: CloudResource,
) -> Finding | None:
    """Detect broad-access grants configured on an S3 bucket ACL."""

    if resource.resource_type != "storage_bucket":
        return None

    acl_details = resource.properties.get("public_acl_details")

    # Missing or inaccessible ACL information is not proof of exposure.
    if not isinstance(acl_details, list) or not acl_details:
        return None

    block_public_access = resource.properties.get("block_public_access")

    # Bucket-level IgnorePublicAcls neutralizes the bucket's public ACL grants.
    if (
        isinstance(block_public_access, dict)
        and block_public_access.get("IgnorePublicAcls") is True
    ):
        return None

    relevant_grants = []
    grant_severities = []

    for grant in acl_details:
        if not isinstance(grant, dict):
            continue

        grantee = grant.get("grantee")

        if grantee not in ACL_GRANT_SEVERITY:
            continue

        permission_value = grant.get("permission")

        if isinstance(permission_value, str) and permission_value.strip():
            permission = permission_value.strip().upper()
        else:
            permission = "UNKNOWN"

        severity = _get_acl_grant_severity(grantee, permission)

        relevant_grants.append(
            {
                "grantee": grantee,
                "permission": permission,
            }
        )
        grant_severities.append(severity)

    if not relevant_grants:
        return None

    highest_severity = max(
        grant_severities,
        key=SEVERITY_RANK.__getitem__,
    )

    grant_descriptions = []

    for grant in relevant_grants:
        if grant["grantee"] == "AllUsers":
            scope = "anyone, including anonymous users"
        else:
            scope = "any AWS account using authenticated requests"

        grant_descriptions.append(
            f"{grant['grantee']} has {grant['permission']} permission ({scope})"
        )

    grant_summary = "; ".join(grant_descriptions)

    if block_public_access is None:
        exposure_context = (
            "Bucket-level Block Public Access settings could not be inspected, "
            "so the effective impact of these grants is unknown."
        )

    elif not isinstance(block_public_access, dict) or not isinstance(
        block_public_access.get("IgnorePublicAcls"), bool
    ):
        exposure_context = (
            "Bucket-level IgnorePublicAcls configuration is incomplete. "
            "The effective impact of these grants is unknown."
        )

    elif block_public_access.get("BlockPublicAcls") is True:
        exposure_context = (
            "BlockPublicAcls is enabled, but that setting does not neutralize "
            "existing ACL grants. IgnorePublicAcls is not enabled at the "
            "bucket level. Other AWS controls may still affect effective access."
        )

    else:
        exposure_context = (
            "IgnorePublicAcls is not enabled at the bucket level. "
            "Account-level or organization-level controls and S3 Object "
            "Ownership may still affect effective access."
        )

    return Finding(
        rule_id="STORAGE004",
        resource_id=resource.id,
        title="Broad S3 bucket ACL permissions detected",
        severity=highest_severity,
        description=(
            f"Storage resource {resource.name} has broad ACL grants: "
            f"{grant_summary}. {exposure_context} "
            "This finding identifies configured permissions; it does not "
            "independently confirm that the resource is publicly reachable."
        ),
        recommendation=(
            "Remove unnecessary broad ACL grants. Prefer IAM and bucket "
            "policies with least privilege. Review account-level and "
            "organization-level Block Public Access settings and S3 Object "
            "Ownership to verify effective exposure."
        ),
    )
