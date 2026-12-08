from cloudguard.models import CloudResource, Finding


def _get_valid_policy_data(
    resource: CloudResource,
) -> tuple[str, list[str]] | None:
    """Validate and retrieve IAM policy data."""

    if resource.resource_type != "iam_policy":
        return None

    effect = resource.properties.get("effect")
    actions = resource.properties.get("actions")

    if effect not in ("Allow", "Deny"):
        return None

    if not isinstance(actions, list) or not actions:
        return None

    if not all(isinstance(action, str) and action.strip() for action in actions):
        return None

    return effect, actions


def check_wildcard_iam_permissions(
    resource: CloudResource,
) -> Finding | None:
    """Detect policies that allow all actions."""

    policy_data = _get_valid_policy_data(resource)

    if policy_data is None:
        return None

    effect, actions = policy_data

    if effect == "Allow" and "*" in actions:
        return Finding(
            rule_id="IAM001",
            resource_id=resource.id,
            title="Overly permissive IAM permissions",
            severity="HIGH",
            description=(f"IAM resource {resource.name} allows all actions."),
            recommendation=(
                "Replace wildcard permissions with only the actions required."
            ),
        )

    return None


def check_broad_iam_permissions(
    resource: CloudResource,
) -> Finding | None:
    """Detect wildcard permissions within the IAM service."""

    policy_data = _get_valid_policy_data(resource)

    if policy_data is None:
        return None

    effect, actions = policy_data

    if effect != "Allow":
        return None

    # IAM001 already reports a global wildcard.
    if "*" in actions:
        return None

    broad_iam_actions = [
        action
        for action in actions
        if action.lower().startswith("iam:") and "*" in action
    ]

    if broad_iam_actions:
        return Finding(
            rule_id="IAM002",
            resource_id=resource.id,
            title="Broad IAM administrative permissions",
            severity="HIGH",
            description=(
                f"IAM resource {resource.name} "
                "contains wildcard IAM service permissions: "
                f"{', '.join(broad_iam_actions)}."
            ),
            recommendation=(
                "Replace wildcard IAM service permissions "
                "with specific actions required by the workload."
            ),
        )

    return None
