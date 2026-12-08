import pytest

from cloudguard.models import Finding
from cloudguard.risk import calculate_finding_risk, calculate_total_risk


def create_finding(severity: str) -> Finding:
    return Finding(
        rule_id="TEST001",
        resource_id="resource-01",
        title="Test finding",
        severity=severity,
        description="Test description.",
        recommendation="Test recommendation.",
    )


@pytest.mark.parametrize(
    ("severity", "expected_score"),
    [
        ("CRITICAL", 10),
        ("HIGH", 7),
        ("MEDIUM", 4),
        ("LOW", 1),
    ],
)
def test_calculate_finding_risk(severity, expected_score):
    finding = create_finding(severity)

    assert calculate_finding_risk(finding) == expected_score


def test_calculate_total_risk():
    findings = [
        create_finding("CRITICAL"),
        create_finding("HIGH"),
        create_finding("CRITICAL"),
    ]

    assert calculate_total_risk(findings) == 27


def test_calculate_total_risk_with_no_findings():
    assert calculate_total_risk([]) == 0


def test_unsupported_severity_is_rejected():
    finding = create_finding("UNKNOWN")

    with pytest.raises(ValueError):
        calculate_finding_risk(finding)
