from cloudguard.models import AssessmentStatus, CloudResource
from cloudguard.scanner import scan_resources_detailed


def make_bucket(**overrides):
    properties = {
        "iam_policy_status": "available",
        "iam_policy": {
            "version": 3,
            "bindings": [],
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


def test_public_iam_with_inherited_pap_and_enforced_project_policy_passes():
    bucket = make_bucket(iam_policy=public_iam_policy())

    result = scan_resources_detailed([bucket])

    assert not any(f.rule_id == "GCPSTORAGE001" for f in result.findings)
    assert assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.PASS


def test_public_iam_with_inherited_pap_and_unenforced_project_policy_fails():
    bucket = make_bucket(
        iam_policy=public_iam_policy(),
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
    bucket = make_bucket(
        iam_policy=conditional_public_iam_policy(),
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

    bucket = make_bucket(
        iam_policy=policy,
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
        }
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
    bucket = make_bucket(iam_policy_status="access_denied", iam_policy=None)

    result = scan_resources_detailed([bucket])

    assert (
        assessment_for(result, "GCPSTORAGE001").status == AssessmentStatus.NOT_ASSESSED
    )


def test_missing_acl_evidence_is_not_assessed():
    bucket = make_bucket(bucket_acl_status="access_denied", bucket_acl=None)

    result = scan_resources_detailed([bucket])

    assert (
        assessment_for(result, "GCPSTORAGE002").status == AssessmentStatus.NOT_ASSESSED
    )


def test_all_authenticated_users_are_treated_as_public():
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
