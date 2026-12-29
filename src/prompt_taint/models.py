"""Shared result and severity models."""

from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class Finding:
    file: str
    line: int
    rule_id: str
    severity: Severity
    message: str
    snippet: str
    column: int = 1
    suppressed: bool = False
