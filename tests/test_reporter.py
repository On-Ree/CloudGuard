import json

from cloudguard.models import Finding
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

    # Verify severity summary
    assert report["severity_summary"]["CRITICAL"] == 1
    assert report["severity_summary"]["HIGH"] == 1

    # Verify individual finding risk scores
    assert report["findings"][0]["risk_score"] == 10
    assert report["findings"][1]["risk_score"] == 7

    # Verify combined risk score
    assert report["total_risk_score"] == 17

    # Verify finding details
    assert report["findings"][0]["rule_id"] == "STORAGE001"
