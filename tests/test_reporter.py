import json

from cloudguard.models import (
    AssessmentStatus,
    Finding,
    RuleAssessment,
)
from cloudguard.reporter import generate_json_report


def test_generate_json_report(tmp_path):
    findings = [
        Finding(
            rule_id="STORAGE001",
            resource_id="bucket-01",
            title="Public storage access",
            severity="CRITICAL",
            description="Storage bucket is publicly accessible.",
            recommendation="Disable public access.",
        ),
        Finding(
            rule_id="IAM001",
            resource_id="role-01",
            title="Wildcard IAM permissions",
            severity="HIGH",
            description="IAM policy allows all actions.",
            recommendation="Apply least privilege.",
        ),
    ]

    output_path = tmp_path / "reports" / "report.json"

    result = generate_json_report(
        findings=findings,
        resources_scanned=5,
        output_path=output_path,
    )

    assert result == output_path
    assert output_path.exists()

    report = json.loads(output_path.read_text(encoding="utf-8"))

    assert report["resources_scanned"] == 5
    assert report["total_findings"] == 2

    assert report["severity_summary"]["CRITICAL"] == 1
    assert report["severity_summary"]["HIGH"] == 1

    assert report["findings"][0]["risk_score"] == 10
    assert report["findings"][1]["risk_score"] == 7

    assert report["total_risk_score"] == 17

    assert report["findings"][0]["rule_id"] == "STORAGE001"


def test_json_report_includes_assessment_coverage(tmp_path):
    findings = [
        Finding(
            rule_id="DB001",
            resource_id="database-01",
            title="Publicly accessible database",
            severity="CRITICAL",
            description="Database allows public access.",
            recommendation="Disable public accessibility.",
        )
    ]

    assessments = [
        RuleAssessment(
            rule_id="STORAGE001",
            resource_id="bucket-01",
            status=AssessmentStatus.PASS,
        ),
        RuleAssessment(
            rule_id="DB001",
            resource_id="database-01",
            status=AssessmentStatus.FAIL,
        ),
        RuleAssessment(
            rule_id="IAM001",
            resource_id="role-01",
            status=AssessmentStatus.NOT_ASSESSED,
            reason="IAM policy evidence was unavailable.",
        ),
    ]

    output_path = tmp_path / "report.json"

    generate_json_report(
        findings=findings,
        resources_scanned=3,
        output_path=output_path,
        assessments=assessments,
    )

    report = json.loads(output_path.read_text(encoding="utf-8"))

    coverage = report["assessment_coverage"]

    assert coverage["available"] is True

    assert coverage["summary"] == {
        "total": 3,
        "PASS": 1,
        "FAIL": 1,
        "NOT_ASSESSED": 1,
    }

    assert len(coverage["assessments"]) == 3

    assert coverage["assessments"][0]["status"] == "PASS"
    assert coverage["assessments"][1]["status"] == "FAIL"

    assert coverage["assessments"][2]["status"] == "NOT_ASSESSED"
    assert (
        coverage["assessments"][2]["reason"] == "IAM policy evidence was unavailable."
    )


def test_json_report_marks_missing_assessment_coverage(tmp_path):
    output_path = tmp_path / "report.json"

    generate_json_report(
        findings=[],
        resources_scanned=2,
        output_path=output_path,
    )

    report = json.loads(output_path.read_text(encoding="utf-8"))

    assert report["assessment_coverage"]["available"] is False
    assert report["assessment_coverage"]["summary"] is None
    assert report["assessment_coverage"]["assessments"] == []
