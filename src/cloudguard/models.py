from dataclasses import dataclass, field
from typing import Any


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
