from collections import Counter
from datetime import datetime, timezone
from html import escape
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


def generate_html_report(
    findings: list[Finding],
    resources_scanned: int,
    output_path: str | Path,
    assessments: list[RuleAssessment] | None = None,
) -> Path:
    """Generate and save an HTML security scan report."""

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

        if not all(
            isinstance(assessment.status, AssessmentStatus)
            for assessment in assessments
        ):
            raise TypeError("Every assessment must have a valid AssessmentStatus.")

    severity_counts = Counter(finding.severity for finding in findings)
    total_risk_score = calculate_total_risk(findings)
    timestamp = datetime.now(timezone.utc).isoformat()

    severity_cards = ""

    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        count = severity_counts.get(severity, 0)

        severity_cards += f"""
        <div class="card {severity.lower()}">
            <h3>{severity}</h3>
            <p>{count}</p>
        </div>
        """

    findings_rows = ""

    for finding in findings:
        risk_score = calculate_finding_risk(finding)

        findings_rows += f"""
        <tr>
            <td>{escape(finding.rule_id)}</td>
            <td>{escape(finding.resource_id)}</td>
            <td>{escape(finding.title)}</td>
            <td>
                <span class="severity {escape(finding.severity.lower())}">
                    {escape(finding.severity)}
                </span>
            </td>
            <td>{risk_score}</td>
            <td>{escape(finding.description)}</td>
            <td>{escape(finding.recommendation)}</td>
        </tr>
        """

    if not findings:
        if assessments is None:
            empty_findings_message = (
                "No findings were supplied. Assessment coverage is unavailable."
            )
        else:
            failed_checks = sum(
                assessment.status == AssessmentStatus.FAIL for assessment in assessments
            )
            unassessed_checks = sum(
                assessment.status == AssessmentStatus.NOT_ASSESSED
                for assessment in assessments
            )

            if failed_checks:
                empty_findings_message = (
                    "Assessment records contain failed checks, "
                    "but no corresponding findings were supplied. "
                    "Review the assessment records."
                )
            elif unassessed_checks:
                empty_findings_message = (
                    "No findings were detected among completed checks. "
                    "Some checks were not assessed."
                )
            elif not assessments:
                empty_findings_message = "No assessment records were generated."
            else:
                empty_findings_message = (
                    "No misconfigurations detected in completed assessments."
                )

        findings_rows = f"""
        <tr>
            <td colspan="7">{escape(empty_findings_message)}</td>
        </tr>
        """

    assessment_section = ""

    if assessments is None:
        assessment_section = """
        <section class="assessment-container">
            <h2>Assessment Coverage</h2>

            <p class="coverage-warning">
                Assessment coverage is unavailable because it was not supplied.
                A report without findings must not be interpreted as
                a fully completed assessment.
            </p>
        </section>
        """
    else:
        assessment_counts = Counter(
            assessment.status.value for assessment in assessments
        )

        pass_count = assessment_counts.get("PASS", 0)
        fail_count = assessment_counts.get("FAIL", 0)
        not_assessed_count = assessment_counts.get("NOT_ASSESSED", 0)

        assessment_cards = f"""
        <div class="coverage-card pass">
            <h3>PASS</h3>
            <p>{pass_count}</p>
        </div>

        <div class="coverage-card fail">
            <h3>FAIL</h3>
            <p>{fail_count}</p>
        </div>

        <div class="coverage-card not-assessed">
            <h3>NOT ASSESSED</h3>
            <p>{not_assessed_count}</p>
        </div>
        """

        if not_assessed_count:
            coverage_message = (
                "Some security checks could not be completed. "
                "Review the reasons in the assessment records."
            )
            coverage_class = "coverage-warning"

        elif not assessments:
            coverage_message = (
                "No assessment records were generated. Coverage cannot be established."
            )
            coverage_class = "coverage-warning"

        else:
            coverage_message = (
                "All generated assessments had sufficient evidence. "
                "Review individual findings for detected issues."
            )
            coverage_class = "coverage-success"

        assessment_rows = ""

        for assessment in assessments:
            status = assessment.status.value

            reason = escape(assessment.reason) if assessment.reason is not None else "—"

            assessment_rows += f"""
            <tr>
                <td>{escape(assessment.rule_id)}</td>
                <td>{escape(assessment.resource_id)}</td>
                <td>
                    <span class="assessment-status {status.lower().replace("_", "-")}">
                        {escape(status)}
                    </span>
                </td>
                <td>{reason}</td>
            </tr>
            """

        if not assessments:
            assessment_rows = """
            <tr>
                <td colspan="4">No assessment records available.</td>
            </tr>
            """

        assessment_section = f"""
        <section class="assessment-container">
            <h2>Assessment Coverage</h2>

            <div class="coverage-overview">
                <div class="coverage-card">
                    <h3>Total Assessments</h3>
                    <p>{len(assessments)}</p>
                </div>

                {assessment_cards}
            </div>

            <p class="{coverage_class}">
                {escape(coverage_message)}
            </p>

            <div class="table-container">
                <h3>Individual Assessment Results</h3>

                <table>
                    <thead>
                        <tr>
                            <th>Rule ID</th>
                            <th>Resource ID</th>
                            <th>Status</th>
                            <th>Reason</th>
                        </tr>
                    </thead>

                    <tbody>
                        {assessment_rows}
                    </tbody>
                </table>
            </div>
        </section>
        """

    html_content = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>CloudGuard Security Report</title>

        <style>
            body {{
                font-family: Arial, sans-serif;
                background: #f1f5f9;
                color: #1e293b;
                margin: 0;
                padding: 30px;
            }}

            .container {{
                max-width: 1200px;
                margin: auto;
            }}

            header {{
                background: #0f172a;
                color: white;
                padding: 25px;
                border-radius: 10px;
                margin-bottom: 25px;
            }}

            .overview {{
                display: flex;
                gap: 20px;
                margin-bottom: 25px;
                flex-wrap: wrap;
            }}

            .overview-item {{
                background: white;
                padding: 20px;
                border-radius: 8px;
                flex: 1;
                min-width: 180px;
            }}

            .cards {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
                gap: 15px;
                margin-bottom: 30px;
            }}

            .card {{
                background: white;
                padding: 20px;
                border-radius: 8px;
                border-left: 5px solid #64748b;
            }}

            .card p,
            .coverage-card p {{
                font-size: 28px;
                font-weight: bold;
            }}

            .critical {{ border-color: #dc2626; }}
            .high {{ border-color: #ea580c; }}
            .medium {{ border-color: #ca8a04; }}
            .low {{ border-color: #16a34a; }}

            .assessment-container {{
                margin-top: 30px;
                margin-bottom: 30px;
            }}

            .coverage-overview {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
                gap: 15px;
                margin-bottom: 20px;
            }}

            .coverage-card {{
                background: white;
                padding: 18px;
                border-radius: 8px;
                border-left: 5px solid #64748b;
            }}

            .coverage-card p {{
                margin-bottom: 0;
            }}

            .coverage-card.pass {{
                border-color: #16a34a;
            }}

            .coverage-card.fail {{
                border-color: #dc2626;
            }}

            .coverage-card.not-assessed {{
                border-color: #ca8a04;
            }}

            .coverage-warning {{
                background: #fef3c7;
                color: #92400e;
                padding: 14px;
                border-radius: 6px;
            }}

            .coverage-success {{
                background: #dcfce7;
                color: #166534;
                padding: 14px;
                border-radius: 6px;
            }}

            .assessment-status {{
                padding: 5px 9px;
                border-radius: 5px;
                font-weight: bold;
                font-size: 12px;
            }}

            .assessment-status.pass {{
                background: #dcfce7;
                color: #166534;
            }}

            .assessment-status.fail {{
                background: #fee2e2;
                color: #991b1b;
            }}

            .assessment-status.not-assessed {{
                background: #fef3c7;
                color: #92400e;
            }}

            .table-container {{
                background: white;
                padding: 20px;
                border-radius: 10px;
                overflow-x: auto;
            }}

            table {{
                width: 100%;
                border-collapse: collapse;
                min-width: 950px;
            }}

            th, td {{
                padding: 12px;
                text-align: left;
                border-bottom: 1px solid #e2e8f0;
            }}

            th {{
                background: #f8fafc;
            }}

            .severity {{
                padding: 5px 9px;
                border-radius: 5px;
                font-weight: bold;
                font-size: 12px;
            }}

            .severity.critical {{
                background: #fee2e2;
                color: #991b1b;
            }}

            .severity.high {{
                background: #ffedd5;
                color: #9a3412;
            }}

            .severity.medium {{
                background: #fef9c3;
                color: #854d0e;
            }}

            .severity.low {{
                background: #dcfce7;
                color: #166534;
            }}

            footer {{
                margin-top: 25px;
                text-align: center;
                color: #64748b;
            }}
        </style>
    </head>

    <body>
        <div class="container">

            <header>
                <h1>CloudGuard Security Report</h1>
                <p>Cloud Security Misconfiguration Assessment</p>
                <p>Generated: {escape(timestamp)}</p>
            </header>

            <section class="overview">
                <div class="overview-item">
                    <h3>Resources Scanned</h3>
                    <p>{resources_scanned}</p>
                </div>

                <div class="overview-item">
                    <h3>Total Findings</h3>
                    <p>{len(findings)}</p>
                </div>

                <div class="overview-item">
                    <h3>Total Risk Score</h3>
                    <p>{total_risk_score}</p>
                </div>
            </section>

            <h2>Severity Overview</h2>

            <section class="cards">
                {severity_cards}
            </section>

            {assessment_section}

            <section class="table-container">
                <h2>Security Findings</h2>

                <table>
                    <thead>
                        <tr>
                            <th>Rule ID</th>
                            <th>Resource ID</th>
                            <th>Title</th>
                            <th>Severity</th>
                            <th>Risk Score</th>
                            <th>Description</th>
                            <th>Recommendation</th>
                        </tr>
                    </thead>

                    <tbody>
                        {findings_rows}
                    </tbody>
                </table>
            </section>

            <footer>
                <p>Generated by CloudGuard</p>
            </footer>

        </div>
    </body>
    </html>
    """

    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    output_file.write_text(html_content, encoding="utf-8")

    return output_file
