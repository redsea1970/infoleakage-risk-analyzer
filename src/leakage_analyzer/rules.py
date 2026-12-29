"""Detection rules for potentially sensitive information."""

import re
from dataclasses import dataclass

from leakage_analyzer.models import RiskLevel


@dataclass(frozen=True, slots=True)
class DetectionRule:
    rule_id: str
    category: str
    risk: RiskLevel
    description: str
    pattern: re.Pattern[str]


RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        "EMAIL",
        "personal_data",
        RiskLevel.MEDIUM,
        "Email address",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    DetectionRule(
        "PRIVATE_KEY",
        "credential",
        RiskLevel.CRITICAL,
        "Private key material",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
    DetectionRule(
        "API_TOKEN",
        "credential",
        RiskLevel.HIGH,
        "Potential API token assignment",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|access[_-]?token|secret[_-]?key)\b"""
            r"""\s*[:=]\s*["']?[A-Za-z0-9_\-./+=]{12,}"""
        ),
    ),
    DetectionRule(
        "PASSWORD",
        "credential",
        RiskLevel.HIGH,
        "Potential hardcoded password",
        re.compile(
            r"""(?i)\bpassword\b\s*[:=]\s*["'][^"']{4,}["']"""
        ),
    ),
    DetectionRule(
        "PHONE",
        "personal_data",
        RiskLevel.LOW,
        "Potential phone number",
        re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)"),
    ),
)
