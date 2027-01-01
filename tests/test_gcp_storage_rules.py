import pytest

from cloudguard.models import AssessmentStatus, CloudResource
from cloudguard.scanner import scan_resources_detailed


def make_bucket(**overrides):
    properties = {
        "iam_policy_status": "available",
        "iam_policy": {
            "version": 3,
            "bindings": [],
        },
        "iam_policy_analysis_status": "available",
        "iam_policy_analysis": {
            "scope": "organizations/123",
            "scope_type": "organization",
            "organization_scope_verified": True,
            "fully_explored": True,
            "non_critical_error_count": 0,
            "public_grants": [],
            "conditional_public_grants": [],
        },
        "public_access_prevention_status": "available",
        "public_access_prevention": "inherited",
        "project_public_access_prevention_status": "available",
        "project_public_access_prevention": True,
        "uniform_bucket_level_access_status": "available",
        "uniform_bucket_level_access": False,
        "bucket_acl_status": "available",
        "bucket_acl": [],
        "default_object_acl_status": "available",
        "default_object_acl": [],
        "object_acls_status": "available",
        "object_acl_public_entries": [],
        "object_acl_object_count": 0,
        "object_acl_page_count": 1,
        "object_acl_unknown_role_count": 0,
    }
    properties.update(overrides)

    return CloudResource(
        id="gcp-bucket-001",
        provider="gcp",
        resource_type="gcp_storage_bucket",
        name="assessment-test-bucket",
        region="US",
        properties=properties,
    )


def assessment_for(result, rule_id):
    return next(item for item in result.assessments if item.rule_id == rule_id)


def public_iam_policy():
    return {
        "version": 3,
        "bindings": [
            {
                "role": "roles/storage.objectViewer",
                "members": ["allUsers"],
            }
        ],
    }


def conditional_public_iam_policy():
    return {
        "version": 3,
        "bindings": [
            {
                "role": "roles/storage.objectViewer",
                "members": ["allUsers"],
                "condition": {
                    "title": "Time-limited access",
                    "expression": ("request.time < timestamp('2030-01-01T00:00:00Z')"),
                },
            }
        ],
    }


def test_private_gcp_bucket_passes_both_rules():
    result = scan_resources_detailed([make_bucket()])

    assert result.findings == []
    assert assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.PASS
    assert assessment_for(result, "GCPSTORAGE002").status == AssessmentStatus.PASS


def test_complete_organization_analysis_passes_when_pap_is_disabled_and_private():
    bucket = make_bucket(project_public_access_prevention=False)

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.PASS


def test_public_iam_with_inherited_pap_and_enforced_project_policy_passes():
    bucket = make_bucket(iam_policy=public_iam_policy())

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.PASS


def test_public_iam_with_inherited_pap_and_unenforced_project_policy_fails():
    analysis = make_bucket().properties["iam_policy_analysis"]
    analysis["public_grants"] = [public_analysis_grant()]
    bucket = make_bucket(
        iam_policy=public_iam_policy(),
        iam_policy_analysis=analysis,
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.FAIL


def test_public_iam_with_inherited_pap_and_unknown_project_policy_is_not_assessed():
    bucket = make_bucket(
        iam_policy=public_iam_policy(),
        project_public_access_prevention=None,
        project_public_access_prevention_status="access_denied",
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assert (
        assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.NOT_ASSESSED
    )


def test_public_iam_with_enforced_bucket_pap_passes():
    bucket = make_bucket(
        iam_policy=public_iam_policy(),
        public_access_prevention="enforced",
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.PASS


def test_conditional_public_iam_with_pap_disabled_is_not_assessed():
    analysis = make_bucket().properties["iam_policy_analysis"]
    analysis["conditional_public_grants"] = [public_analysis_grant(conditioned=True)]
    bucket = make_bucket(
        iam_policy=conditional_public_iam_policy(),
        iam_policy_analysis=analysis,
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)

    assessment = assessment_for(result, "GCPSTORAGE001")
    assert assessment.status == AssessmentStatus.NOT_ASSESSED
    assert assessment.reason == (
        "A conditional public IAM binding could not be assessed reliably."
    )


def test_conditional_public_iam_with_pap_enforced_passes():
    bucket = make_bucket(
        iam_policy=conditional_public_iam_policy(),
        project_public_access_prevention=True,
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.PASS


def test_unconditional_public_iam_still_fails_with_conditional_public_binding():
    policy = public_iam_policy()
    policy["bindings"].extend(conditional_public_iam_policy()["bindings"])

    analysis = make_bucket().properties["iam_policy_analysis"]
    analysis["public_grants"] = [public_analysis_grant()]
    analysis["conditional_public_grants"] = [public_analysis_grant(conditioned=True)]
    bucket = make_bucket(
        iam_policy=policy,
        iam_policy_analysis=analysis,
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert any(f.rule_id == "GCPSTORAGE001" for f in result.findings)

    assessment = assessment_for(result, "GCPSTORAGE001")
    assert assessment.status == AssessmentStatus.FAIL
    assert assessment.reason == (
        "A conditional public IAM binding could not be assessed reliably."
    )


def test_malformed_iam_member_evidence_does_not_crash_scanner():
    bucket = make_bucket(
        iam_policy={
            "version": 3,
            "bindings": [
                {
                    "role": "roles/storage.objectViewer",
                    "members": [{"unexpected": "value"}],
                }
            ],
        },
        iam_policy_analysis_status="invalid_response",
        iam_policy_analysis=None,
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assert (
        assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.NOT_ASSESSED
    )


def test_public_acl_with_inherited_pap_and_enforced_project_policy_passes():
    bucket = make_bucket(
        bucket_acl=[{"entity": "allUsers", "role": "READER"}],
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE002" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE002").status == AssessmentStatus.PASS


def test_public_acl_with_inherited_pap_and_unenforced_project_policy_fails():
    bucket = make_bucket(
        bucket_acl=[{"entity": "allUsers", "role": "READER"}],
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert any(f.rule_id == "GCPSTORAGE002" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE002").status == AssessmentStatus.FAIL


def test_public_acl_with_unknown_project_policy_is_not_assessed():
    bucket = make_bucket(
        bucket_acl=[{"entity": "allUsers", "role": "READER"}],
        project_public_access_prevention=None,
        project_public_access_prevention_status="access_denied",
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE002" for f in result.findings)
    assert (
        assessment_for(result, "GCPSTORAGE002").status == AssessmentStatus.NOT_ASSESSED
    )


def test_public_acl_with_enforced_bucket_pap_passes():
    bucket = make_bucket(
        bucket_acl=[{"entity": "allUsers", "role": "READER"}],
        public_access_prevention="enforced",
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE002" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE002").status == AssessmentStatus.PASS


def test_enforced_pap_allows_acl_pass_without_object_acl_enumeration():
    bucket = make_bucket(
        public_access_prevention="enforced",
        object_acls_status="access_denied",
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE002" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE002").status == AssessmentStatus.PASS


def test_public_acl_with_uniform_access_enabled_is_not_applicable():
    bucket = make_bucket(
        uniform_bucket_level_access=True,
        bucket_acl_status="not_applicable",
        default_object_acl_status="not_applicable",
        bucket_acl=None,
        default_object_acl=None,
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE002" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE002").status == AssessmentStatus.PASS


def test_missing_iam_policy_is_not_assessed():
    bucket = make_bucket(
        iam_policy_status="access_denied",
        iam_policy=None,
        iam_policy_analysis_status="access_denied",
        iam_policy_analysis=None,
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert (
        assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.NOT_ASSESSED
    )


def test_missing_acl_evidence_is_not_assessed():
    bucket = make_bucket(
        bucket_acl_status="access_denied",
        bucket_acl=None,
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert (
        assessment_for(result, "GCPSTORAGE002").status == AssessmentStatus.NOT_ASSESSED
    )


def test_all_authenticated_users_are_treated_as_public():
    analysis = make_bucket().properties["iam_policy_analysis"]
    analysis["public_grants"] = [public_analysis_grant("allAuthenticatedUsers")]
    bucket = make_bucket(
        iam_policy={
            "version": 3,
            "bindings": [
                {
                    "role": "roles/storage.objectViewer",
                    "members": ["allAuthenticatedUsers"],
                }
            ],
        },
        iam_policy_analysis=analysis,
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.FAIL


def test_public_bucket_acl_finding_survives_unavailable_default_object_acl():
    bucket = make_bucket(
        bucket_acl=[{"entity": "allUsers", "role": "READER"}],
        default_object_acl_status="access_denied",
        default_object_acl=None,
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert any(f.rule_id == "GCPSTORAGE002" for f in result.findings)

    assessment = assessment_for(result, "GCPSTORAGE002")
    assert assessment.status == AssessmentStatus.FAIL
    assert assessment.reason == (
        "default_object_acl evidence is unavailable or unrecognized."
    )


def test_public_default_object_acl_finding_survives_unavailable_bucket_acl():
    bucket = make_bucket(
        bucket_acl_status="access_denied",
        bucket_acl=None,
        default_object_acl=[{"entity": "allUsers", "role": "READER"}],
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert any(f.rule_id == "GCPSTORAGE002" for f in result.findings)

    assessment = assessment_for(result, "GCPSTORAGE002")
    assert assessment.status == AssessmentStatus.FAIL
    assert assessment.reason == "bucket_acl evidence is unavailable or unrecognized."


def test_unrecognized_iam_policy_with_an_invalid_binding_is_not_trusted():
    policy = public_iam_policy()
    policy["bindings"].extend(conditional_public_iam_policy()["bindings"])
    policy["bindings"].append({"role": "roles/storage.objectViewer"})
    bucket = make_bucket(
        iam_policy=policy,
        iam_policy_status="unrecognized",
        iam_policy_analysis_status="unrecognized",
        iam_policy_analysis=None,
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert result.findings == []
    assert (
        assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.NOT_ASSESSED
    )


def test_unrecognized_iam_policy_without_a_conditional_cause_is_not_trusted():
    bucket = make_bucket(
        iam_policy=public_iam_policy(),
        iam_policy_status="unrecognized",
        iam_policy_analysis_status="unrecognized",
        iam_policy_analysis=None,
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert result.findings == []
    assert (
        assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.NOT_ASSESSED
    )


def assert_not_confirmed(bucket, rule_id):
    result = scan_resources_detailed([bucket])

    assert result.findings == []
    assert assessment_for(result, rule_id).status == AssessmentStatus.NOT_ASSESSED


@pytest.mark.parametrize("status", ["available", "unrecognized"])
@pytest.mark.parametrize(
    "bad_binding",
    [
        None,
        {"members": ["allUsers"]},
        {"role": " ", "members": ["allUsers"]},
        {"role": "roles/viewer", "members": []},
        {"role": "roles/viewer", "members": "allUsers"},
        {"role": "roles/viewer", "members": [None]},
        {"role": "roles/viewer", "members": ["not-a-principal"]},
        {"role": "roles/viewer", "members": ["allUsers"], "condition": "always"},
        {"role": "roles/viewer", "members": ["allUsers"], "condition": {}},
        {
            "role": "roles/viewer",
            "members": ["allUsers"],
            "condition": {"expression": " "},
        },
    ],
)
def test_malformed_iam_binding_prevents_a_finding(status, bad_binding):
    policy = public_iam_policy()
    policy["bindings"].extend(conditional_public_iam_policy()["bindings"])
    policy["bindings"].append(bad_binding)
    bucket = make_bucket(
        iam_policy=policy,
        iam_policy_status=status,
        iam_policy_analysis_status="invalid_response",
        iam_policy_analysis=None,
        project_public_access_prevention=False,
    )

    assert_not_confirmed(bucket, "GCPSTORAGE001")


@pytest.mark.parametrize("status", ["available", "unrecognized"])
@pytest.mark.parametrize("policy", [None, [], {}, {"bindings": "allUsers"}])
def test_malformed_iam_policy_prevents_a_finding(status, policy):
    bucket = make_bucket(
        iam_policy=policy,
        iam_policy_status=status,
        iam_policy_analysis_status="invalid_response",
        iam_policy_analysis=None,
        project_public_access_prevention=False,
    )

    assert_not_confirmed(bucket, "GCPSTORAGE001")


@pytest.mark.parametrize("status", ["available", "unrecognized"])
@pytest.mark.parametrize("source", ["bucket_acl", "default_object_acl"])
@pytest.mark.parametrize(
    "bad_entry",
    [
        None,
        {"role": "READER"},
        {"entity": "allUsers"},
        {"entity": "", "role": "READER"},
        {"entity": "somebody", "role": "READER"},
        {"entity": "user-", "role": "READER"},
        {"entity": "group-", "role": "READER"},
        {"entity": "domain-", "role": "READER"},
        {"entity": "project-", "role": "READER"},
        {"entity": "user-a@example.com", "role": ""},
        {"entity": "user-a@example.com", "role": "  "},
        {"entity": "user-a@example.com", "role": None},
    ],
)
def test_malformed_acl_entry_prevents_a_finding(status, source, bad_entry):
    overrides = {
        source: [{"entity": "allUsers", "role": "READER"}, bad_entry],
        f"{source}_status": status,
    }
    bucket = make_bucket(project_public_access_prevention=False, **overrides)

    assert_not_confirmed(bucket, "GCPSTORAGE002")


# Inherited IAM analysis


def public_analysis_grant(principal="allUsers", *, conditioned=False):
    grant = {
        "principal": principal,
        "role": "roles/storage.objectViewer",
        "attached_resource": "//cloudresourcemanager.googleapis.com/projects/123",
        "permissions": ["storage.objects.get", "storage.objects.list"],
    }
    if conditioned:
        grant["condition"] = {
            "title": "Time-limited access",
            "expression": "request.time < timestamp('2030-01-01T00:00:00Z')",
        }
    return grant


def test_inherited_public_iam_grant_is_detected():
    bucket = make_bucket(
        project_public_access_prevention=False,
        iam_policy_analysis={
            **make_bucket().properties["iam_policy_analysis"],
            "public_grants": [public_analysis_grant()],
        },
    )

    result = scan_resources_detailed([bucket])

    assert any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.FAIL


def test_public_iam_grant_requires_object_permission_evidence():
    grant = public_analysis_grant()
    grant["permissions"] = ["storage.buckets.get"]
    analysis = make_bucket().properties["iam_policy_analysis"]
    analysis["public_grants"] = [grant]

    bucket = make_bucket(
        project_public_access_prevention=False,
        iam_policy=public_iam_policy(),
        iam_policy_analysis=analysis,
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assessment = assessment_for(result, "GCPSTORAGE001")
    assert assessment.status == AssessmentStatus.NOT_ASSESSED
    assert "without valid object-permission evidence" in assessment.reason


def test_malformed_policy_analyzer_grant_does_not_become_a_clean_pass():
    analysis = make_bucket().properties["iam_policy_analysis"]
    analysis["public_grants"] = [
        {
            "principal": [],
            "role": "roles/storage.objectViewer",
            "permissions": ["storage.objects.get"],
        }
    ]
    bucket = make_bucket(
        project_public_access_prevention=False,
        iam_policy_analysis=analysis,
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assessment = assessment_for(result, "GCPSTORAGE001")
    assert assessment.status == AssessmentStatus.NOT_ASSESSED
    assert "without valid object-permission evidence" in assessment.reason


def test_public_custom_role_without_confirmed_object_permissions_is_not_assessed():
    policy = {
        "version": 3,
        "bindings": [
            {
                "role": "projects/demo-project/roles/publicMetadataViewer",
                "members": ["allUsers"],
            }
        ],
    }
    bucket = make_bucket(
        iam_policy=policy,
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assessment = assessment_for(result, "GCPSTORAGE001")
    assert assessment.status == AssessmentStatus.NOT_ASSESSED
    assert "did not confirm which object permissions" in assessment.reason


def test_inherited_all_authenticated_users_grant_is_detected():
    bucket = make_bucket(
        project_public_access_prevention=False,
        iam_policy_analysis={
            **make_bucket().properties["iam_policy_analysis"],
            "public_grants": [public_analysis_grant("allAuthenticatedUsers")],
        },
    )

    result = scan_resources_detailed([bucket])

    assert any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.FAIL


def test_incomplete_policy_analyzer_result_does_not_produce_a_clean_pass():
    bucket = make_bucket(
        project_public_access_prevention=False,
        iam_policy_analysis_status="unrecognized",
        iam_policy_analysis={
            **make_bucket().properties["iam_policy_analysis"],
            "fully_explored": False,
        },
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assert (
        assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.NOT_ASSESSED
    )


def test_organization_analysis_without_verified_project_hierarchy_is_not_assessed():
    analysis = make_bucket().properties["iam_policy_analysis"]
    analysis["organization_scope_verified"] = False

    bucket = make_bucket(
        project_public_access_prevention=False,
        iam_policy_analysis=analysis,
    )

    result = scan_resources_detailed([bucket])

    assessment = assessment_for(result, "GCPSTORAGE001")
    assert assessment.status == AssessmentStatus.NOT_ASSESSED
    assert "could not be verified" in assessment.reason


def test_project_scoped_policy_analysis_does_not_claim_inherited_coverage():
    analysis = make_bucket().properties["iam_policy_analysis"]
    analysis["scope"] = "projects/demo-project"
    analysis["scope_type"] = "project"

    bucket = make_bucket(
        project_public_access_prevention=False,
        iam_policy_analysis=analysis,
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assessment = assessment_for(result, "GCPSTORAGE001")
    assert assessment.status == AssessmentStatus.NOT_ASSESSED
    assert "organization_id" in assessment.reason


def test_confirmed_public_iam_grant_is_kept_when_analysis_is_incomplete():
    analysis = make_bucket().properties["iam_policy_analysis"]
    analysis["fully_explored"] = False
    analysis["public_grants"] = [public_analysis_grant()]

    bucket = make_bucket(
        project_public_access_prevention=False,
        iam_policy_analysis_status="unrecognized",
        iam_policy_analysis=analysis,
    )

    result = scan_resources_detailed([bucket])

    assert any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.FAIL
    assert assessment_for(result, "GCPSTORAGE001").reason is not None


def test_policy_analyzer_unavailable_does_not_treat_role_name_as_object_access():
    bucket = make_bucket(
        iam_policy=public_iam_policy(),
        project_public_access_prevention=False,
        iam_policy_analysis=None,
        iam_policy_analysis_status="access_denied",
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assessment = assessment_for(result, "GCPSTORAGE001")
    assert assessment.status == AssessmentStatus.NOT_ASSESSED
    assert "Policy Analyzer evidence" in assessment.reason


# Existing object ACL assessment


def public_object_acl(object_name="public.txt", principal="allUsers", role="READER"):
    return {
        "object": object_name,
        "generation": "1234567890",
        "entity": principal,
        "role": role,
    }


def test_existing_public_object_acl_is_detected():
    bucket = make_bucket(
        project_public_access_prevention=False,
        object_acl_public_entries=[public_object_acl()],
    )

    result = scan_resources_detailed([bucket])

    assert any(f.rule_id == "GCPSTORAGE002" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE002").status == AssessmentStatus.FAIL


def test_existing_object_acl_grant_is_preserved_when_listing_is_incomplete():
    bucket = make_bucket(
        project_public_access_prevention=False,
        object_acl_public_entries=[public_object_acl()],
        object_acls_status="partial_access_denied",
    )

    result = scan_resources_detailed([bucket])

    assert any(f.rule_id == "GCPSTORAGE002" for f in result.findings)
    assessment = assessment_for(result, "GCPSTORAGE002")
    assert assessment.status == AssessmentStatus.FAIL
    assert "Existing object ACL evidence" in assessment.reason


def test_incomplete_existing_object_acl_listing_is_not_a_pass():
    bucket = make_bucket(
        object_acls_status="access_denied",
        project_public_access_prevention=False,
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE002" for f in result.findings)
    assert (
        assessment_for(result, "GCPSTORAGE002").status == AssessmentStatus.NOT_ASSESSED
    )


def test_public_acl_object_acl_requires_valid_public_grant_role():
    bucket = make_bucket(
        project_public_access_prevention=False,
        object_acl_public_entries=[public_object_acl(role="FUTURE_ROLE")],
        object_acls_status="unrecognized",
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE002" for f in result.findings)
    assert (
        assessment_for(result, "GCPSTORAGE002").status == AssessmentStatus.NOT_ASSESSED
    )


def test_uniform_bucket_level_access_skips_existing_object_acl_assessment():
    bucket = make_bucket(
        uniform_bucket_level_access=True,
        bucket_acl=None,
        bucket_acl_status="not_applicable",
        default_object_acl=None,
        default_object_acl_status="not_applicable",
        object_acls_status="not_applicable",
        object_acl_public_entries=[],
    )

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE002" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE002").status == AssessmentStatus.PASS
