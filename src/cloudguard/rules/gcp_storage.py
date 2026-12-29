"""GCP-specific security rules for Google Cloud Storage buckets."""

from cloudguard.models import CloudResource, Finding

PUBLIC_PRINCIPALS = {"allUsers", "allAuthenticatedUsers"}
ACL_ENTITY_PREFIXES = ("user-", "group-", "domain-", "project-")
ACL_GRANTING_ROLES = {
    "bucket_acl": {"OWNER", "READER", "WRITER"},
    "default_object_acl": {"OWNER", "READER"},
}


def _properties(resource: CloudResource) -> dict | None:
    """Return resource properties when they are valid."""
    if not isinstance(resource.properties, dict):
        return None
    return resource.properties


def _has_public_member(binding: dict) -> bool:
    """Return whether a binding contains a recognized public principal."""
    members = binding.get("members")

    return isinstance(members, list) and any(
        isinstance(member, str) and member in PUBLIC_PRINCIPALS for member in members
    )


def _public_iam_grant(properties: dict) -> bool:
    """Check for an unconditional public IAM grant."""
    policy = properties.get("iam_policy")

    if not isinstance(policy, dict):
        return False

    bindings = policy.get("bindings")

    if not isinstance(bindings, list):
        return False

    return any(
        isinstance(binding, dict)
        and binding.get("condition") is None
        and _has_public_member(binding)
        for binding in bindings
    )


def _conditional_public_iam_grant(properties: dict) -> bool:
    """Check whether a public IAM grant has a condition."""
    policy = properties.get("iam_policy")

    if not isinstance(policy, dict):
        return False

    bindings = policy.get("bindings")

    if not isinstance(bindings, list):
        return False

    return any(
        isinstance(binding, dict)
        and binding.get("condition") is not None
        and _has_public_member(binding)
        for binding in bindings
    )


def _is_principal(member: object) -> bool:
    """Match the collector's accepted IAM principal formats."""
    return isinstance(member, str) and (member in PUBLIC_PRINCIPALS or ":" in member)


def _is_valid_binding(binding: object) -> bool:
    """Return whether a normalized IAM binding is structurally valid."""
    if not isinstance(binding, dict):
        return False

    role = binding.get("role")
    members = binding.get("members")
    condition = binding.get("condition")

    return (
        isinstance(role, str)
        and bool(role.strip())
        and isinstance(members, list)
        and bool(members)
        and all(map(_is_principal, members))
        and (
            condition is None
            or (
                isinstance(condition, dict)
                and isinstance(condition.get("expression"), str)
                and bool(condition["expression"].strip())
            )
        )
    )


def _iam_policy_is_assessable(properties: dict) -> bool:
    """Return whether IAM bindings can be used as evidence.

    Every binding must be valid. The collector also marks a valid policy
    ``unrecognized`` when it has a conditional public binding, so no other
    unrecognized policy is trusted.
    """
    status = properties.get("iam_policy_status")
    policy = properties.get("iam_policy")

    if status not in ("available", "unrecognized") or not isinstance(policy, dict):
        return False

    bindings = policy.get("bindings")

    if not isinstance(bindings, list) or not all(map(_is_valid_binding, bindings)):
        return False

    return status == "available" or _conditional_public_iam_grant(properties)


def _is_valid_acl_entry(entry: object) -> bool:
    """Match the collector's accepted ACL entry format."""
    if not isinstance(entry, dict):
        return False

    entity = entry.get("entity")
    role = entry.get("role")

    if not isinstance(entity, str) or not isinstance(role, str) or not role.strip():
        return False

    return entity in PUBLIC_PRINCIPALS or any(
        entity.startswith(prefix) and len(entity) > len(prefix)
        for prefix in ACL_ENTITY_PREFIXES
    )


def _public_acl_grant(properties: dict) -> bool:
    """Check each ACL source for a public principal with a granting role."""
    for source, granting_roles in ACL_GRANTING_ROLES.items():
        # "unrecognized" means some role is unknown. Other entries still count.
        if properties.get(f"{source}_status") not in ("available", "unrecognized"):
            continue

        entries = properties.get(source)

        if not isinstance(entries, list) or not all(map(_is_valid_acl_entry, entries)):
            continue

        if any(
            entry["entity"] in PUBLIC_PRINCIPALS and entry["role"] in granting_roles
            for entry in entries
        ):
            return True

    return False


def _effective_pap(properties: dict) -> bool | None:
    """Return effective PAP enforcement using bucket and project evidence.

    True means PAP is enforced.
    False means PAP is not enforced.
    None means the available evidence is insufficient or unrecognized.
    """
    bucket_status = properties.get("public_access_prevention_status")

    if bucket_status != "available":
        return None

    bucket_setting = properties.get("public_access_prevention")

    if bucket_setting == "enforced":
        return True

    if bucket_setting != "inherited":
        return None

    project_status = properties.get("project_public_access_prevention_status")
    project_policy = properties.get("project_public_access_prevention")

    if project_status != "available" or type(project_policy) is not bool:
        return None

    return project_policy


def _pap_is_enforced(properties: dict) -> bool:
    """Return whether effective evidence confirms PAP is enforced."""
    return _effective_pap(properties) is True


def _pap_is_explicitly_not_enforced(properties: dict) -> bool:
    """Return whether effective evidence confirms PAP is not enforced."""
    return _effective_pap(properties) is False


def check_gcp_public_iam_access(
    resource: CloudResource,
) -> Finding | None:
    """Detect unconditional public IAM access when effective PAP is disabled."""
    properties = _properties(resource)

    if properties is None:
        return None

    if not _iam_policy_is_assessable(properties):
        return None

    if not _public_iam_grant(properties):
        return None

    if not _pap_is_explicitly_not_enforced(properties):
        return None

    return Finding(
        rule_id="GCPSTORAGE001",
        resource_id=resource.id,
        title="Google Cloud Storage bucket has public IAM access",
        severity="HIGH",
        description=(
            f"Bucket {resource.name} grants access to all users or all "
            "authenticated users through an unconditional IAM policy "
            "binding, and effective Public Access Prevention is not enforced."
        ),
        recommendation=(
            "Remove public principals from the bucket IAM policy unless "
            "public access is explicitly required and approved. Review "
            "the effective Public Access Prevention policy."
        ),
    )


def check_gcp_public_acl_access(
    resource: CloudResource,
) -> Finding | None:
    """Detect confirmed public ACL access when effective PAP is not enforced.

    A confirmed grant in either successfully collected ACL source is enough
    to report a finding. The evidence validator separately determines
    whether both ACL sources were collected successfully.
    """
    properties = _properties(resource)

    if properties is None:
        return None

    if properties.get("uniform_bucket_level_access_status") != "available":
        return None

    uniform_access = properties.get("uniform_bucket_level_access")

    if type(uniform_access) is not bool or uniform_access:
        return None

    if not _public_acl_grant(properties):
        return None

    if not _pap_is_explicitly_not_enforced(properties):
        return None

    return Finding(
        rule_id="GCPSTORAGE002",
        resource_id=resource.id,
        title="Google Cloud Storage bucket has public ACL access",
        severity="HIGH",
        description=(
            f"Bucket {resource.name} grants access to all users or all "
            "authenticated users through its bucket ACL or default "
            "object ACL, and effective Public Access Prevention is "
            "not enforced."
        ),
        recommendation=(
            "Remove public ACL grants unless public access is explicitly "
            "required and approved. Consider enabling Uniform Bucket-Level "
            "Access and review the effective Public Access Prevention policy."
        ),
    )


def check_gcp_iam_evidence(resource: CloudResource) -> str | None:
    """Validate evidence required to assess public IAM access."""
    properties = _properties(resource)

    if properties is None:
        return "GCP bucket properties are unavailable."

    if not _iam_policy_is_assessable(properties):
        return "Bucket IAM policy evidence is unavailable or unrecognized."

    has_unconditional_public_grant = _public_iam_grant(properties)
    has_conditional_public_grant = _conditional_public_iam_grant(properties)

    if not has_unconditional_public_grant and not has_conditional_public_grant:
        return None

    effective_pap = _effective_pap(properties)

    if effective_pap is None:
        return (
            "Public IAM access exists, but effective Public Access "
            "Prevention could not be established."
        )

    if effective_pap is True:
        return None

    if has_conditional_public_grant:
        return "A conditional public IAM binding could not be assessed reliably."

    return None


def check_gcp_acl_evidence(resource: CloudResource) -> str | None:
    """Validate evidence required to assess public ACL access."""
    properties = _properties(resource)

    if properties is None:
        return "GCP bucket properties are unavailable."

    if properties.get("uniform_bucket_level_access_status") != "available":
        return "Uniform Bucket-Level Access configuration is unavailable."

    uniform_access = properties.get("uniform_bucket_level_access")

    if type(uniform_access) is not bool:
        return "Uniform Bucket-Level Access configuration is invalid."

    if uniform_access:
        return None

    for source in ("bucket_acl", "default_object_acl"):
        if properties.get(f"{source}_status") != "available":
            return f"{source} evidence is unavailable or unrecognized."

        entries = properties.get(source)

        if not isinstance(entries, list):
            return f"{source} evidence is invalid."

        for entry in entries:
            if not _is_valid_acl_entry(entry):
                return f"An entry in {source} could not be interpreted."

    if _public_acl_grant(properties) and _effective_pap(properties) is None:
        return (
            "Public ACL access exists, but effective Public Access "
            "Prevention could not be established."
        )

    return None
