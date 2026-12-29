"""Core data models for leakage analysis."""

from dataclasses import dataclass
from enum import StrEnum


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    category: str
    risk: RiskLevel
    file_path: str
    line_number: int
    matched_value: str
    description: str
