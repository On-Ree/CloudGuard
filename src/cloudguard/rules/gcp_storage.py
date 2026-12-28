"""GCP-specific security rules for Google Cloud Storage buckets."""

from cloudguard.models import CloudResource, Finding

PUBLIC_PRINCIPALS = {"allUsers", "allAuthenticatedUsers"}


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


def _public_acl_grant(properties: dict) -> bool:
    """Check available ACL sources for confirmed public principals."""
    for source in ("bucket_acl", "default_object_acl"):
        if properties.get(f"{source}_status") != "available":
            continue

        entries = properties.get(source)

        if not isinstance(entries, list):
            continue

        if any(
            isinstance(entry, dict)
            and isinstance(entry.get("entity"), str)
            and entry["entity"] in PUBLIC_PRINCIPALS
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

    if properties.get("iam_policy_status") != "available":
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

    if properties.get("iam_policy_status") != "available":
        return "Bucket IAM policy evidence is unavailable or unrecognized."

    policy = properties.get("iam_policy")

    if not isinstance(policy, dict):
        return "Bucket IAM policy evidence is invalid."

    bindings = policy.get("bindings")

    if not isinstance(bindings, list):
        return "Bucket IAM policy bindings are invalid."

    for binding in bindings:
        if not isinstance(binding, dict):
            return "A bucket IAM policy binding is invalid."

        members = binding.get("members")

        if not isinstance(members, list) or not all(
            isinstance(member, str) for member in members
        ):
            return "Bucket IAM policy members are invalid."

        condition = binding.get("condition")

        if condition is not None and not isinstance(condition, dict):
            return "A bucket IAM condition is invalid."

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
            if (
                not isinstance(entry, dict)
                or not isinstance(entry.get("entity"), str)
                or not isinstance(entry.get("role"), str)
            ):
                return f"An entry in {source} could not be interpreted."

    if _public_acl_grant(properties) and _effective_pap(properties) is None:
        return (
            "Public ACL access exists, but effective Public Access "
            "Prevention could not be established."
        )

    return None
