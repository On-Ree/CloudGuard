from dataclasses import FrozenInstanceError

import pytest

from cloudguard.models import (
    AssessmentStatus,
    CloudResource,
    Finding,
    RuleAssessment,
    ScanResult,
)


def test_cloud_resource_creation():
    resource = CloudResource(
        id="bucket-001",
        provider="aws",
        resource_type="storage_bucket",
        name="test-bucket",
        region="af-south-1",
    )

    assert resource.provider == "aws"
    assert resource.name == "test-bucket"
    assert resource.properties == {}
    assert resource.tags == {}


def test_assessment_status_values():
    assert AssessmentStatus.PASS == "PASS"
    assert AssessmentStatus.FAIL == "FAIL"
    assert AssessmentStatus.NOT_ASSESSED == "NOT_ASSESSED"


def test_rule_assessment_creation():
    assessment = RuleAssessment(
        rule_id="STORAGE001",
        resource_id="bucket-001",
        status=AssessmentStatus.PASS,
    )

    assert assessment.rule_id == "STORAGE001"
    assert assessment.resource_id == "bucket-001"
    assert assessment.status == AssessmentStatus.PASS
    assert assessment.reason is None


def test_rule_assessment_is_immutable():
    assessment = RuleAssessment(
        rule_id="STORAGE001",
        resource_id="bucket-001",
        status=AssessmentStatus.PASS,
    )

    with pytest.raises(FrozenInstanceError):
        assessment.status = AssessmentStatus.FAIL


def test_scan_result_has_independent_default_lists():
    first = ScanResult()
    second = ScanResult()

    first.assessments.append(
        RuleAssessment(
            rule_id="STORAGE001",
            resource_id="bucket-001",
            status=AssessmentStatus.PASS,
        )
    )

    assert len(first.assessments) == 1
    assert second.assessments == []
    assert second.findings == []


def test_scan_result_stores_findings_and_assessments():
    finding = Finding(
        rule_id="STORAGE001",
        resource_id="bucket-001",
        title="Public storage access",
        severity="CRITICAL",
        description="Storage bucket has public access.",
        recommendation="Review the bucket policy.",
    )

    assessment = RuleAssessment(
        rule_id="STORAGE001",
        resource_id="bucket-001",
        status=AssessmentStatus.FAIL,
        reason="Public access was detected.",
    )

    result = ScanResult(
        findings=[finding],
        assessments=[assessment],
    )

    assert result.findings == [finding]
    assert result.assessments == [assessment]
