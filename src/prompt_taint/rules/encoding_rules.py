"""Strict, non-executing inspection of suspicious Base64 text."""

import base64
import binascii
import re

from prompt_taint.config import BASE64_MIN_LENGTH
from prompt_taint.models import Finding, Severity
from prompt_taint.rules.base import make_finding
from prompt_taint.rules.override_rules import suspicious_override_match

BASE64_PATTERN = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")


def _line_and_column(text: str, index: int) -> tuple[int, int]:
    prefix = text[:index]
    line_breaks = prefix.count("\n") + prefix.count("\r") - prefix.count("\r\n")
    last_break = max(prefix.rfind("\n"), prefix.rfind("\r"))
    return line_breaks + 1, index - last_break


def detect_encoded_payloads(file: str, text: str) -> list[Finding]:
    findings: list[Finding] = []

    for candidate in BASE64_PATTERN.finditer(text):
        encoded = candidate.group(0)
        if len(encoded.rstrip("=")) < BASE64_MIN_LENGTH:
            continue
        try:
            decoded_bytes = base64.b64decode(encoded, validate=True)
            decoded = decoded_bytes.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if not decoded or sum(character.isprintable() for character in decoded) / len(decoded) < 0.9:
            continue

        decoded_match = suspicious_override_match(decoded)
        if decoded_match:
            rule_id = "PT011"
            severity = Severity.HIGH
            message = "Base64 payload decodes to suspicious prompt override or secret-transfer instructions"
        else:
            rule_id = "PT010"
            severity = Severity.INFO
            message = "Decodable printable Base64 text detected"

        line, column = _line_and_column(text, candidate.start())
        line_start = max(text.rfind("\n", 0, candidate.start()), text.rfind("\r", 0, candidate.start())) + 1
        line_endings = [
            position
            for position in (
                text.find("\n", candidate.end()),
                text.find("\r", candidate.end()),
            )
            if position >= 0
        ]
        line_end = min(line_endings) if line_endings else len(text)
        findings.append(
            make_finding(
                file,
                line,
                column,
                rule_id,
                severity,
                message,
                text[line_start:line_end],
            )
        )
    return findings
