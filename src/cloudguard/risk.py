from cloudguard.models import Finding

SEVERITY_SCORES = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 1,
}


def calculate_finding_risk(finding: Finding) -> int:
    """Calculate the risk score for an individual finding."""

    if not isinstance(finding, Finding):
        raise TypeError("finding must be a Finding instance.")

    score = SEVERITY_SCORES.get(finding.severity)

    if score is None:
        raise ValueError(f"Unsupported severity level: {finding.severity}")

    return score


def calculate_total_risk(findings: list[Finding]) -> int:
    """Calculate the combined risk score for all findings."""

    if not isinstance(findings, list):
        raise TypeError("findings must be a list.")

    return sum(calculate_finding_risk(finding) for finding in findings)
