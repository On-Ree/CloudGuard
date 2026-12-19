from cloudguard.html_reporter import generate_html_report
from cloudguard.models import (
    AssessmentStatus,
    Finding,
    RuleAssessment,
)


def test_generate_html_report(tmp_path):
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

    output_path = tmp_path / "reports" / "report.html"

    result = generate_html_report(
        findings=findings,
        resources_scanned=5,
        output_path=output_path,
    )

    assert result == output_path
    assert output_path.exists()

    report = output_path.read_text(encoding="utf-8")

    assert "CloudGuard Security Report" in report
    assert "Resources Scanned" in report
    assert "5" in report
    assert "Public storage access" in report
    assert "STORAGE001" in report
    assert "CRITICAL" in report
    assert "HIGH" in report
    assert "Disable public access." in report

    # Verify total risk score.
    assert "Total Risk Score" in report
    assert "<p>17</p>" in report

    # Verify individual risk scores.
    assert "<td>10</td>" in report
    assert "<td>7</td>" in report

    assert "Risk Score" in report


def test_html_report_escapes_untrusted_text(tmp_path):
    findings = [
        Finding(
            rule_id="TEST001",
            resource_id="resource-01",
            title="<script>alert('test')</script>",
            severity="LOW",
            description="Test description.",
            recommendation="Test recommendation.",
        ),
    ]

    output_path = tmp_path / "report.html"

    generate_html_report(
        findings=findings,
        resources_scanned=1,
        output_path=output_path,
    )

    report = output_path.read_text(encoding="utf-8")

    assert "<script>" not in report
    assert "&lt;script&gt;" in report


def test_html_report_displays_assessment_coverage(tmp_path):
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

    output_path = tmp_path / "report.html"

    generate_html_report(
        findings=findings,
        resources_scanned=3,
        output_path=output_path,
        assessments=assessments,
    )

    report = output_path.read_text(encoding="utf-8")

    assert "Assessment Coverage" in report
    assert "Total Assessments" in report
    assert "PASS" in report
    assert "FAIL" in report
    assert "NOT ASSESSED" in report

    assert "IAM policy evidence was unavailable." in report
    assert "Individual Assessment Results" in report


def test_html_report_warns_when_assessment_coverage_is_unavailable(
    tmp_path,
):
    output_path = tmp_path / "report.html"

    generate_html_report(
        findings=[],
        resources_scanned=2,
        output_path=output_path,
    )

    report = output_path.read_text(encoding="utf-8")

    assert "Assessment Coverage" in report
    assert "Assessment coverage is unavailable" in report
    assert "it was not supplied" in report
    assert "must not be interpreted" in report


def test_html_report_escapes_assessment_reasons(tmp_path):
    assessments = [
        RuleAssessment(
            rule_id="IAM001",
            resource_id="role-01",
            status=AssessmentStatus.NOT_ASSESSED,
            reason="<script>alert('test')</script>",
        )
    ]

    output_path = tmp_path / "report.html"

    generate_html_report(
        findings=[],
        resources_scanned=1,
        output_path=output_path,
        assessments=assessments,
    )

    report = output_path.read_text(encoding="utf-8")

    assert "<script>" not in report
    assert "&lt;script&gt;" in report
