"""GCP-specific security rules for Google Cloud Storage buckets."""

from cloudguard.models import CloudResource, Finding

PUBLIC_PRINCIPALS = {"allUsers", "allAuthenticatedUsers"}
ACL_ENTITY_PREFIXES = ("user-", "group-", "domain-", "project-")
ACL_GRANTING_ROLES = {
    "bucket_acl": {"OWNER", "READER", "WRITER"},
    "default_object_acl": {"OWNER", "READER"},
    "object_acl_public_entries": {"OWNER", "READER"},
}

# Policy Analyzer grants are relevant to this rule only when they prove at least
# one object-level permission. A public IAM binding can also carry a role that
# only exposes bucket metadata; the role name alone is not proof of object access.
OBJECT_ACCESS_PERMISSIONS = {
    "storage.objects.get",
    "storage.objects.list",
    "storage.objects.create",
    "storage.objects.update",
    "storage.objects.delete",
    "storage.objects.getIamPolicy",
    "storage.objects.setIamPolicy",
}


def _properties(resource: CloudResource) -> dict | None:
    """Return resource properties when they are valid."""
    if not isinstance(resource.properties, dict):
        return None
    return resource.properties


def _is_public_principal(value: object) -> bool:
    """Return whether a value is one of the two recognized public principals."""
    return isinstance(value, str) and value in PUBLIC_PRINCIPALS


def _has_public_member(binding: dict) -> bool:
    """Return whether a binding contains a recognized public principal."""
    members = binding.get("members")

    return isinstance(members, list) and any(
        _is_public_principal(member) for member in members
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
    """Return whether the direct bucket IAM policy is structurally usable."""
    status = properties.get("iam_policy_status")
    policy = properties.get("iam_policy")

    if status not in ("available", "unrecognized") or not isinstance(policy, dict):
        return False

    bindings = policy.get("bindings")

    if not isinstance(bindings, list) or not all(map(_is_valid_binding, bindings)):
        return False

    if status == "available":
        return True

    # The collector's only recognized reason for this status is a conditional
    # public binding. Do not trust arbitrary unrecognized policy data.
    return any(
        isinstance(binding, dict)
        and binding.get("condition") is not None
        and _has_public_member(binding)
        for binding in bindings
    )


def _direct_public_iam_bindings(properties: dict) -> list[dict]:
    """Return public bindings observed in the current bucket IAM policy.

    These bindings prove that a public principal was assigned a role, but they
    do not prove which permissions that role grants. Policy Analyzer permission
    evidence is required before treating a binding as object access.
    """
    if not _iam_policy_is_assessable(properties):
        return []

    policy = properties["iam_policy"]
    return [binding for binding in policy["bindings"] if _has_public_member(binding)]


def _analysis_grant_has_object_permission(grant: object) -> bool:
    """Return whether a Policy Analyzer grant proves relevant object access."""
    if not isinstance(grant, dict):
        return False

    role = grant.get("role")
    permissions = grant.get("permissions")

    return (
        isinstance(role, str)
        and bool(role.strip())
        and isinstance(permissions, list)
        and bool(permissions)
        and all(
            isinstance(permission, str) and permission.strip()
            for permission in permissions
        )
        and set(permissions).issubset(OBJECT_ACCESS_PERMISSIONS)
        and bool(permissions)
    )


def _analysis_grants(properties: dict, key: str) -> list[dict]:
    """Return public grants backed by explicit object-permission evidence."""
    analysis = properties.get("iam_policy_analysis")

    if not isinstance(analysis, dict):
        return []

    grants = analysis.get(key)

    if not isinstance(grants, list):
        return []

    return [
        grant
        for grant in grants
        if isinstance(grant, dict)
        and _is_public_principal(grant.get("principal"))
        and _analysis_grant_has_object_permission(grant)
    ]


def _analysis_has_unresolved_public_grant(properties: dict) -> bool:
    """Detect public analyzer entries lacking usable permission evidence."""
    analysis = properties.get("iam_policy_analysis")

    if not isinstance(analysis, dict):
        return False

    for key in ("public_grants", "conditional_public_grants"):
        grants = analysis.get(key)

        if not isinstance(grants, list):
            continue

        if any(
            not isinstance(grant, dict)
            or not _is_public_principal(grant.get("principal"))
            or not _analysis_grant_has_object_permission(grant)
            for grant in grants
        ):
            return True

    return False


def _has_confirmed_public_iam_grant(properties: dict) -> bool:
    """Return true only when Policy Analyzer confirms public object access."""
    return bool(_analysis_grants(properties, "public_grants"))


def _has_conditional_public_iam_grant(properties: dict) -> bool:
    """Return true only when Policy Analyzer confirms conditional object access."""
    return bool(_analysis_grants(properties, "conditional_public_grants"))


def _has_direct_public_iam_binding(properties: dict) -> bool:
    """Return whether the current direct policy has any public binding."""
    return bool(_direct_public_iam_bindings(properties))


def _has_direct_conditional_public_iam_binding(properties: dict) -> bool:
    """Return whether the direct policy has a conditional public binding."""
    return any(
        binding.get("condition") is not None
        for binding in _direct_public_iam_bindings(properties)
    )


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


def _is_valid_object_acl_entry(entry: object) -> bool:
    """Validate a public object ACL entry retained by the collector."""
    if not isinstance(entry, dict):
        return False

    object_name = entry.get("object")
    generation = entry.get("generation")

    valid_generation = generation is None or (
        isinstance(generation, (str, int)) and str(generation).isdigit()
    )

    return (
        isinstance(object_name, str)
        and bool(object_name.strip())
        and valid_generation
        and _is_public_principal(entry.get("entity"))
        and entry.get("role") in ("OWNER", "READER")
    )


def _public_acl_grant(properties: dict) -> bool:
    """Check for a public grant in any collected bucket or object ACL source."""
    for source, granting_roles in ACL_GRANTING_ROLES.items():
        status = properties.get(f"{source}_status")

        # A positive entry retained from a partially read object listing is
        # useful evidence even though the complete list could not be read.
        if status not in ("available", "unrecognized") and source != (
            "object_acl_public_entries"
        ):
            continue

        entries = properties.get(source)

        if not isinstance(entries, list):
            continue

        if source == "object_acl_public_entries":
            valid_entries = [
                entry for entry in entries if _is_valid_object_acl_entry(entry)
            ]
        else:
            # Bucket/default ACL responses are validated as a whole by the
            # collector. Do not use a partly malformed list as a finding source.
            if not all(map(_is_valid_acl_entry, entries)):
                continue
            valid_entries = entries

        if any(
            entry["entity"] in PUBLIC_PRINCIPALS and entry["role"] in granting_roles
            for entry in valid_entries
        ):
            return True

    return False


def _effective_pap(properties: dict) -> bool | None:
    """Return effective PAP enforcement using bucket and project evidence.

    True means PAP is enforced. False means PAP is not enforced. None means
    the available evidence is insufficient or unrecognized.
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


def check_gcp_public_iam_access(resource: CloudResource) -> Finding | None:
    """Detect confirmed public allow grants when effective PAP is disabled."""
    properties = _properties(resource)

    if properties is None:
        return None

    if not _has_confirmed_public_iam_grant(properties):
        return None

    if not _pap_is_explicitly_not_enforced(properties):
        return None

    return Finding(
        rule_id="GCPSTORAGE001",
        resource_id=resource.id,
        title="Google Cloud Storage bucket has a public IAM grant",
        severity="HIGH",
        description=(
            f"Bucket {resource.name} has an IAM allow policy that grants "
            "storage object permissions to all users or all authenticated "
            "users (including read, write, or object ACL administration), "
            "and effective Public Access Prevention "
            "is not enforced."
        ),
        recommendation=(
            "Remove public principals from the bucket or inherited IAM allow "
            "policies unless public access is explicitly required and approved. "
            "Review the effective Public Access Prevention policy."
        ),
    )


def check_gcp_public_acl_access(resource: CloudResource) -> Finding | None:
    """Detect public ACL grants when effective PAP is not enforced."""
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
            "authenticated users through its bucket ACL, default object ACL, "
            "or an existing object's ACL, and effective Public Access "
            "Prevention is not enforced."
        ),
        recommendation=(
            "Remove public ACL grants unless public access is explicitly "
            "required and approved. Consider enabling Uniform Bucket-Level "
            "Access and review the effective Public Access Prevention policy."
        ),
    )


def check_gcp_iam_evidence(resource: CloudResource) -> str | None:
    """Validate complete evidence for public IAM allow-policy assessment."""
    properties = _properties(resource)

    if properties is None:
        return "GCP bucket properties are unavailable."

    effective_pap = _effective_pap(properties)

    if effective_pap is True:
        return None

    if effective_pap is None and _has_confirmed_public_iam_grant(properties):
        return (
            "A public IAM allow grant was identified, but effective Public "
            "Access Prevention could not be established."
        )

    if _has_conditional_public_iam_grant(properties) and effective_pap is False:
        return "A conditional public IAM binding could not be assessed reliably."

    if _analysis_has_unresolved_public_grant(properties):
        return (
            "Policy Analyzer returned a public IAM binding without valid object-"
            "permission evidence; IAM coverage is incomplete."
        )

    analysis = properties.get("iam_policy_analysis")
    analysis_status = properties.get("iam_policy_analysis_status")

    if (
        isinstance(analysis, dict)
        and analysis.get("scope_type") == "organization"
        and analysis.get("organization_scope_verified") is not True
    ):
        return (
            "The selected project could not be verified as a descendant of "
            "the requested organization; inherited IAM coverage is incomplete."
        )

    if (
        not isinstance(analysis, dict)
        or analysis_status != "available"
        or analysis.get("fully_explored") is not True
    ):
        return "Cloud Asset Policy Analyzer evidence is unavailable or incomplete."

    if analysis.get("scope_type") != "organization":
        return (
            "Inherited IAM coverage is incomplete: organization_id was not "
            "supplied, so organization- and folder-level policies could not "
            "be ruled out."
        )

    if analysis.get("non_critical_error_count", 0) != 0:
        return (
            "Policy Analyzer returned non-critical errors; IAM coverage is incomplete."
        )

    if effective_pap is None:
        return "Effective Public Access Prevention could not be established."

    if _has_direct_conditional_public_iam_binding(properties) and not (
        _has_conditional_public_iam_grant(properties)
    ):
        return (
            "A conditional public binding exists in the direct bucket IAM policy, "
            "but Policy Analyzer did not confirm its object permissions or condition."
        )

    if _has_direct_public_iam_binding(properties) and not (
        _has_confirmed_public_iam_grant(properties)
        or _has_conditional_public_iam_grant(properties)
    ):
        return (
            "The direct bucket IAM policy contains a public principal, but Policy "
            "Analyzer did not confirm which object permissions the role grants; "
            "IAM coverage is incomplete."
        )

    return None


def check_gcp_acl_evidence(resource: CloudResource) -> str | None:
    """Validate bucket, default-object, and existing-object ACL evidence."""
    properties = _properties(resource)

    if properties is None:
        return "GCP bucket properties are unavailable."

    if _effective_pap(properties) is True:
        return None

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

    if properties.get("object_acls_status") != "available":
        return "Existing object ACL evidence is unavailable or incomplete."

    object_entries = properties.get("object_acl_public_entries")

    if not isinstance(object_entries, list) or not all(
        _is_valid_object_acl_entry(entry) for entry in object_entries
    ):
        return "Existing object ACL evidence is invalid or unrecognized."

    if _public_acl_grant(properties) and _effective_pap(properties) is None:
        return (
            "Public ACL access exists, but effective Public Access "
            "Prevention could not be established."
        )

    return None
