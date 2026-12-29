"""Small helpers shared by rule implementations."""

import unicodedata

from prompt_taint.config import MAX_SNIPPET_LENGTH
from prompt_taint.models import Finding, Severity


def sanitize_snippet(text: str, limit: int = MAX_SNIPPET_LENGTH) -> str:
    """Make untrusted source text safe and legible in terminals and reports."""
    visible: list[str] = []
    for character in text:
        codepoint = ord(character)
        if character == "\x1b":
            visible.append("<ESC>")
        elif character in "\r\n\t":
            visible.append({"\r": "<CR>", "\n": "<LF>", "\t": "<TAB>"}[character])
        elif unicodedata.category(character) in {"Cf", "Cc", "Cs"} or codepoint in range(0xE0000, 0xE0080):
            visible.append(f"<U+{codepoint:04X}>")
        else:
            visible.append(character)

    sanitized = "".join(visible)
    if len(sanitized) > limit:
        return sanitized[: max(0, limit - 3)] + "..."
    return sanitized


def make_finding(
    file: str,
    line: int,
    column: int,
    rule_id: str,
    severity: Severity,
    message: str,
    snippet: str,
) -> Finding:
    return Finding(
        file=file,
        line=max(1, line),
        column=max(1, column),
        rule_id=rule_id,
        severity=severity,
        message=message,
        snippet=sanitize_snippet(snippet),
    )
