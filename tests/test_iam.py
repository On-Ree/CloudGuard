from cloudguard.models import CloudResource
from cloudguard.rules.iam import (
    check_broad_iam_permissions,
    check_wildcard_iam_permissions,
)


def create_iam_resource(
    effect="Allow",
    actions=None,
    resource_type="iam_policy",
):
    return CloudResource(
        id="iam-test-001",
        provider="aws",
        resource_type=resource_type,
        name="test-iam-policy",
        region="af-south-1",
        properties={
            "effect": effect,
            "actions": actions if actions is not None else [],
        },
    )


# IAM001 TESTS


def test_wildcard_iam_permissions_detected():
    resource = create_iam_resource(
        actions=["*"],
    )

    finding = check_wildcard_iam_permissions(resource)

    assert finding is not None
    assert finding.rule_id == "IAM001"
    assert finding.severity == "HIGH"


def test_restricted_iam_permissions_have_no_finding():
    resource = create_iam_resource(
        actions=["s3:GetObject", "s3:PutObject"],
    )

    finding = check_wildcard_iam_permissions(resource)

    assert finding is None


def test_iam_deny_policy_has_no_finding():
    resource = create_iam_resource(
        effect="Deny",
        actions=["*"],
    )

    finding = check_wildcard_iam_permissions(resource)

    assert finding is None


# IAM002 TESTS


def test_broad_iam_permissions_detected():
    resource = create_iam_resource(
        actions=["iam:*"],
    )

    finding = check_broad_iam_permissions(resource)

    assert finding is not None
    assert finding.rule_id == "IAM002"


def test_specific_iam_permissions_are_not_flagged():
    resource = create_iam_resource(
        actions=["iam:GetRole"],
    )

    finding = check_broad_iam_permissions(resource)

    assert finding is None


def test_partial_iam_wildcard_permissions_detected():
    resource = create_iam_resource(
        actions=["iam:Create*"],
    )

    finding = check_broad_iam_permissions(resource)

    assert finding is not None
    assert finding.rule_id == "IAM002"


def test_iam_passrole_wildcard_detected():
    resource = create_iam_resource(
        actions=["iam:PassRole*"],
    )

    finding = check_broad_iam_permissions(resource)

    assert finding is not None


def test_non_iam_service_wildcard_not_flagged_by_iam002():
    resource = create_iam_resource(
        actions=["s3:Get*"],
    )

    finding = check_broad_iam_permissions(resource)

    assert finding is None


def test_global_wildcard_is_not_reported_twice():
    resource = create_iam_resource(
        actions=["*", "iam:*"],
    )

    finding = check_broad_iam_permissions(resource)

    assert finding is None


# INPUT VALIDATION TESTS


def test_iam_policy_with_string_actions_is_ignored():
    resource = create_iam_resource(
        actions="*",
    )

    assert check_wildcard_iam_permissions(resource) is None


def test_iam_policy_with_non_string_actions_is_ignored():
    resource = create_iam_resource(
        actions=["iam:GetRole", 123],
    )

    assert check_broad_iam_permissions(resource) is None


def test_iam_policy_with_missing_effect_is_ignored():
    resource = create_iam_resource(
        actions=["*"],
    )

    del resource.properties["effect"]

    assert check_wildcard_iam_permissions(resource) is None


def test_iam_policy_with_invalid_effect_is_ignored():
    resource = create_iam_resource(
        effect="Unknown",
        actions=["*"],
    )

    assert check_wildcard_iam_permissions(resource) is None


def test_iam_policy_with_empty_actions_is_ignored():
    resource = create_iam_resource(
        actions=[],
    )

    assert check_wildcard_iam_permissions(resource) is None


def test_non_iam_resource_is_ignored():
    resource = create_iam_resource(
        actions=["*"],
        resource_type="storage_bucket",
    )

    assert check_wildcard_iam_permissions(resource) is None
    assert check_broad_iam_permissions(resource) is None
