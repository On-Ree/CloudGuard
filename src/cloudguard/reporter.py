import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from cloudguard.models import (
    AssessmentStatus,
    Finding,
    RuleAssessment,
)
from cloudguard.risk import (
    calculate_finding_risk,
    calculate_total_risk,
)


def generate_json_report(
    findings: list[Finding],
    resources_scanned: int,
    output_path: str | Path,
    assessments: list[RuleAssessment] | None = None,
) -> Path:
    """Generate and save a JSON security scan report."""

    if not isinstance(resources_scanned, int) or isinstance(resources_scanned, bool):
        raise ValueError("resources_scanned must be a non-negative integer.")

    if resources_scanned < 0:
        raise ValueError("resources_scanned cannot be negative.")

    if not isinstance(findings, list):
        raise TypeError("findings must be a list.")

    if not all(isinstance(finding, Finding) for finding in findings):
        raise TypeError("Every item in findings must be a Finding.")

    if assessments is not None:
        if not isinstance(assessments, list):
            raise TypeError("assessments must be a list or None.")

        if not all(
            isinstance(assessment, RuleAssessment) for assessment in assessments
        ):
            raise TypeError("Every item in assessments must be a RuleAssessment.")

    severity_counts = Counter(finding.severity for finding in findings)

    assessment_summary = None
    assessment_records = []

    if assessments is not None:
        assessment_counts = Counter(
            assessment.status.value for assessment in assessments
        )

        assessment_summary = {
            "total": len(assessments),
            "PASS": assessment_counts.get(AssessmentStatus.PASS.value, 0),
            "FAIL": assessment_counts.get(AssessmentStatus.FAIL.value, 0),
            "NOT_ASSESSED": assessment_counts.get(
                AssessmentStatus.NOT_ASSESSED.value, 0
            ),
        }

        assessment_records = [
            {
                "rule_id": assessment.rule_id,
                "resource_id": assessment.resource_id,
                "status": assessment.status.value,
                "reason": assessment.reason,
            }
            for assessment in assessments
        ]

    report = {
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "resources_scanned": resources_scanned,
        "total_findings": len(findings),
        "total_risk_score": calculate_total_risk(findings),
        "severity_summary": {
            "CRITICAL": severity_counts.get("CRITICAL", 0),
            "HIGH": severity_counts.get("HIGH", 0),
            "MEDIUM": severity_counts.get("MEDIUM", 0),
            "LOW": severity_counts.get("LOW", 0),
        },
        "assessment_coverage": {
            "available": assessments is not None,
            "summary": assessment_summary,
            "assessments": assessment_records,
        },
        "findings": [
            {
                "rule_id": finding.rule_id,
                "resource_id": finding.resource_id,
                "title": finding.title,
                "severity": finding.severity,
                "risk_score": calculate_finding_risk(finding),
                "description": finding.description,
                "recommendation": finding.recommendation,
            }
            for finding in findings
        ],
    }

    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    return output_file
