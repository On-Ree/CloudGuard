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


def _get_account_public_access_setting(
    resource: CloudResource,
    setting: str,
) -> bool | None:
    """Return verified account-level Block Public Access evidence."""

    evidence = resource.properties.get("account_block_public_access")

    if not isinstance(evidence, dict):
        return None

    status = evidence.get("status")

    if status not in (
        "configured",
        "not_configured",
        "unrecognized",
    ):
        return None

    configuration = evidence.get("configuration")

    if not isinstance(configuration, dict):
        return None

    value = configuration.get(setting)

    return value if isinstance(value, bool) else None


def _get_public_policy_restriction_context(
    resource: CloudResource,
) -> str:
    """Describe the available RestrictPublicBuckets evidence."""

    bucket_configuration = resource.properties.get("block_public_access")

    bucket_setting = None

    if isinstance(bucket_configuration, dict):
        value = bucket_configuration.get("RestrictPublicBuckets")

        if isinstance(value, bool):
            bucket_setting = value

    account_setting = _get_account_public_access_setting(
        resource,
        "RestrictPublicBuckets",
    )

    if bucket_setting is True or account_setting is True:
        enabled_levels = []

        if bucket_setting is True:
            enabled_levels.append("bucket-level")

        if account_setting is True:
            enabled_levels.append("account-level")

        levels = " and ".join(enabled_levels)

        return (
            f"{levels.capitalize()} RestrictPublicBuckets is enabled. "
            "AWS restricts public and cross-account access to buckets "
            "with public policies, subject to AWS service and authorized "
            "principal exceptions. The policy is still classified as public."
        )

    if bucket_setting is False and account_setting is False:
        return (
            "Neither bucket-level nor account-level RestrictPublicBuckets is enabled."
        )

    return (
        "The effective RestrictPublicBuckets configuration could not "
        "be fully confirmed because some bucket-level or account-level "
        "evidence is unavailable."
    )


def check_public_storage_access(
    resource: CloudResource,
) -> Finding | None:
    """Detect storage bucket policies classified as public."""

    if resource.resource_type != "storage_bucket":
        return None

    public_access = resource.properties.get("public_access")

    if public_access is not True:
        return None

    restriction_context = _get_public_policy_restriction_context(resource)

    return Finding(
        rule_id="STORAGE001",
        resource_id=resource.id,
        title="Public storage bucket policy detected",
        severity="CRITICAL",
        description=(
            f"Storage resource {resource.name} has a bucket policy "
            f"that AWS classifies as public. {restriction_context} "
            "This finding identifies policy configuration; it does not "
            "independently confirm that anonymous users can successfully "
            "access every object."
        ),
        recommendation=(
            "Review the bucket policy's principals, actions, and "
            "conditions. Remove unnecessary public access. If public "
            "access is intentional, verify the effective Block Public "
            "Access settings and document the business justification."
        ),
    )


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

    bucket_ignore_public_acls = None
    bucket_block_public_acls = None

    if isinstance(block_public_access, dict):
        ignore_value = block_public_access.get("IgnorePublicAcls")
        block_value = block_public_access.get("BlockPublicAcls")

        if isinstance(ignore_value, bool):
            bucket_ignore_public_acls = ignore_value

        if isinstance(block_value, bool):
            bucket_block_public_acls = block_value

    account_ignore_public_acls = _get_account_public_access_setting(
        resource,
        "IgnorePublicAcls",
    )

    account_block_public_acls = _get_account_public_access_setting(
        resource,
        "BlockPublicAcls",
    )

    # Either effective IgnorePublicAcls setting neutralizes public ACL grants.
    if bucket_ignore_public_acls is True or account_ignore_public_acls is True:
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

    exposure_context = []
    unknown_settings = []

    # BlockPublicAcls prevents certain new public ACL operations.
    # It does not neutralize existing ACL grants.
    if bucket_block_public_acls is True:
        exposure_context.append(
            "Bucket-level BlockPublicAcls is enabled, but it does not "
            "neutralize existing ACL grants."
        )

    if account_block_public_acls is True:
        exposure_context.append(
            "Account-level BlockPublicAcls is enabled, but it does not "
            "neutralize existing ACL grants."
        )

    if bucket_ignore_public_acls is None:
        unknown_settings.append(
            "Bucket-level IgnorePublicAcls configuration could not be confirmed."
        )

    if account_ignore_public_acls is None:
        account_evidence = resource.properties.get("account_block_public_access")

        if (
            isinstance(account_evidence, dict)
            and account_evidence.get("status") == "unavailable"
        ):
            unknown_settings.append(
                "Account-level IgnorePublicAcls settings could not be inspected."
            )

        elif (
            isinstance(account_evidence, dict)
            and account_evidence.get("status") == "unrecognized"
        ):
            unknown_settings.append(
                "Account-level IgnorePublicAcls configuration was incomplete "
                "or unrecognized."
            )

        else:
            unknown_settings.append(
                "Account-level IgnorePublicAcls evidence was not collected."
            )

    if unknown_settings:
        exposure_context.extend(unknown_settings)
        exposure_context.append("The effective impact of these grants is unknown.")

    else:
        exposure_context.append(
            "Neither bucket-level nor account-level IgnorePublicAcls "
            "is enabled. Other controls not assessed by this rule, such as "
            "S3 Object Ownership, may still affect effective access."
        )

    exposure_description = " ".join(exposure_context)

    return Finding(
        rule_id="STORAGE004",
        resource_id=resource.id,
        title="Broad S3 bucket ACL permissions detected",
        severity=highest_severity,
        description=(
            f"Storage resource {resource.name} has broad ACL grants: "
            f"{grant_summary}. {exposure_description} "
            "This finding identifies configured permissions; it does not "
            "independently confirm that the resource is publicly reachable."
        ),
        recommendation=(
            "Remove unnecessary broad ACL grants. Prefer IAM and bucket "
            "policies with least privilege. Review effective account-level "
            "and bucket-level Block Public Access settings and S3 Object "
            "Ownership to verify effective exposure."
        ),
    )
