from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class AssessmentStatus(StrEnum):
    """Possible outcomes of a security rule assessment."""

    PASS = "PASS"
    FAIL = "FAIL"
    NOT_ASSESSED = "NOT_ASSESSED"


@dataclass
class CloudResource:
    id: str
    provider: str
    resource_type: str
    name: str
    region: str
    properties: dict[str, Any] = field(default_factory=dict)
    tags: dict[str, str] = field(default_factory=dict)


@dataclass
class Finding:
    rule_id: str
    resource_id: str
    title: str
    severity: str
    description: str
    recommendation: str


@dataclass(frozen=True)
class RuleAssessment:
    """Record the assessment outcome for one rule and resource."""

    rule_id: str
    resource_id: str
    status: AssessmentStatus
    reason: str | None = None


@dataclass
class ScanResult:
    """Detailed result of a CloudGuard security scan."""

    findings: list[Finding] = field(default_factory=list)
    assessments: list[RuleAssessment] = field(default_factory=list)
