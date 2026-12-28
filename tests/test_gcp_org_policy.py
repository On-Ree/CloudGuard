import pytest

from cloudguard.collectors.gcp import (
    EvidenceError,
    _validate_effective_public_access_prevention_policy,
)


def test_effective_policy_enforced():
    policy = {"spec": {"rules": [{"enforce": True}]}}

    assert _validate_effective_public_access_prevention_policy(policy) == (
        True,
        "available",
    )


def test_effective_policy_explicitly_not_enforced():
    policy = {"spec": {"rules": [{"enforce": False}]}}

    assert _validate_effective_public_access_prevention_policy(policy) == (
        False,
        "available",
    )


def test_effective_policy_with_no_rules_is_not_enforced():
    policy = {"spec": {"rules": []}}

    assert _validate_effective_public_access_prevention_policy(policy) == (
        False,
        "available",
    )


def test_effective_policy_reset_restores_unenforced_default():
    policy = {"spec": {"reset": True, "rules": []}}

    assert _validate_effective_public_access_prevention_policy(policy) == (
        False,
        "available",
    )


def test_effective_policy_reset_accepts_omitted_default_fields():
    policy = {"spec": {"reset": True}}

    assert _validate_effective_public_access_prevention_policy(policy) == (
        False,
        "available",
    )


def test_effective_policy_reset_rejects_non_empty_rules():
    policy = {
        "spec": {
            "reset": True,
            "rules": [{"enforce": True}],
        }
    }

    with pytest.raises(
        EvidenceError,
        match="Reset organization policy must have an empty rules list",
    ):
        _validate_effective_public_access_prevention_policy(policy)


def test_effective_policy_reset_rejects_invalid_rules_type():
    policy = {
        "spec": {
            "reset": True,
            "rules": None,
        }
    }

    with pytest.raises(
        EvidenceError,
        match="Reset organization policy must have an empty rules list",
    ):
        _validate_effective_public_access_prevention_policy(policy)


def test_effective_policy_reset_rejects_inheritance_from_parent():
    policy = {
        "spec": {
            "reset": True,
            "rules": [],
            "inheritFromParent": True,
        }
    }

    with pytest.raises(
        EvidenceError,
        match="Reset organization policy must not inherit from its parent",
    ):
        _validate_effective_public_access_prevention_policy(policy)


def test_effective_policy_reset_rejects_invalid_inheritance_value():
    policy = {
        "spec": {
            "reset": True,
            "rules": [],
            "inheritFromParent": "false",
        }
    }

    with pytest.raises(
        EvidenceError,
        match="Reset organization policy inheritance flag is invalid",
    ):
        _validate_effective_public_access_prevention_policy(policy)


def test_effective_policy_with_evaluated_condition_is_not_assessed():
    policy = {
        "spec": {
            "rules": [
                {
                    "condition": {"expression": "resource.matchTag('x', 'y')"},
                    "enforce": True,
                }
            ]
        }
    }

    assert _validate_effective_public_access_prevention_policy(policy) == (
        None,
        "unrecognized",
    )


def test_effective_policy_with_multiple_rules_is_not_assessed():
    policy = {"spec": {"rules": [{"enforce": True}, {"enforce": False}]}}

    assert _validate_effective_public_access_prevention_policy(policy) == (
        None,
        "unrecognized",
    )


def test_effective_policy_rejects_missing_spec():
    with pytest.raises(EvidenceError):
        _validate_effective_public_access_prevention_policy({})


def test_effective_policy_rejects_non_boolean_enforcement():
    policy = {"spec": {"rules": [{"enforce": "true"}]}}

    with pytest.raises(EvidenceError):
        _validate_effective_public_access_prevention_policy(policy)
