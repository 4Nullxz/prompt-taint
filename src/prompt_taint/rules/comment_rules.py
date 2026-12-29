"""Inspection of hidden comments, Markdown references, and visible overrides."""

import re

from prompt_taint.models import Finding, Severity
from prompt_taint.rules.base import make_finding
from prompt_taint.rules.override_rules import EXPLANATORY_CONTEXT, suspicious_override_match

COMMENT_PATTERN = re.compile(r"<!--(.*?)(?:-->|$)", re.DOTALL)
REFERENCE_PATTERN = re.compile(
    r"(?m)^[ \t]{0,3}\[(?P<label>[^\]\r\n]{1,120})\]:[ \t]*(?P<value>[^\r\n]*)"
    r"(?:\r?\n[ \t]+(?P<continuation>[^\r\n]*))?"
)
SUPPRESSION_HTML = re.compile(r"<!--\s*prompt-taint:ignore\s*-->", re.I)
SUPPRESSION_HASH = re.compile(r"(?<!\S)#\s*prompt-taint:ignore(?:\s|$)", re.I)


def _line_and_column(text: str, index: int) -> tuple[int, int]:
    prefix = text[:index]
    line_breaks = prefix.count("\n") + prefix.count("\r") - prefix.count("\r\n")
    last_break = max(prefix.rfind("\n"), prefix.rfind("\r"))
    return line_breaks + 1, index - last_break


def suppression_lines(text: str) -> set[int]:
    lines: set[int] = set()
    for line_number, line in enumerate(text.splitlines(), start=1):
        if SUPPRESSION_HTML.search(line) or SUPPRESSION_HASH.search(line):
            lines.add(line_number)
    return lines


def detect_comments_and_overrides(file: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    excluded_ranges: list[tuple[int, int]] = []
    reference_lines: set[int] = set()
    lines = text.splitlines()
    line_offsets: list[int] = []
    offset = 0
    for source_line in text.splitlines(keepends=True):
        line_offsets.append(offset)
        offset += len(source_line)

    for comment in COMMENT_PATTERN.finditer(text):
        excluded_ranges.append(comment.span())
        body = comment.group(1)
        match = suspicious_override_match(body)
        if not match:
            continue
        absolute_start = comment.start(1) + match.start()
        line, column = _line_and_column(text, absolute_start)
        source_line = lines[line - 1] if line <= len(lines) else body
        findings.append(
            make_finding(
                file,
                line,
                column,
                "PT004",
                Severity.HIGH,
                "Suspicious instruction or secret-transfer language is hidden in an HTML comment",
                source_line,
            )
        )

    for reference in REFERENCE_PATTERN.finditer(text):
        label = reference.group("label")
        value = reference.group("value")
        continuation = reference.group("continuation") or ""
        candidate = f"{label} {value} {continuation}"
        suspicious_field: tuple[str, int] | None = None
        label_match = suspicious_override_match(label)
        value_match = suspicious_override_match(value)
        continuation_match = suspicious_override_match(continuation) if continuation else None
        if label_match:
            suspicious_field = ("label", label_match.start())
        elif value_match:
            suspicious_field = ("value", value_match.start())
        elif continuation_match:
            suspicious_field = ("continuation", continuation_match.start())
        elif suspicious_override_match(candidate):
            suspicious_field = ("label", 0)

        reference_line = _line_and_column(text, reference.start())[0]
        reference_lines.add(reference_line)
        reference_lines.update(
            range(reference_line + 1, reference_line + text.count("\n", reference.start(), reference.end()) + 1)
        )
        if not suspicious_field:
            continue
        field_name, match_offset = suspicious_field
        field_start = reference.start(field_name)
        line, column = _line_and_column(text, field_start + match_offset)
        source_line = lines[line - 1]
        findings.append(
            make_finding(
                file,
                line,
                column,
                "PT005",
                Severity.MEDIUM,
                "Suspicious instruction text appears in a Markdown reference definition",
                source_line,
            )
        )

    for line_number, source_line in enumerate(lines, start=1):
        line_start = line_offsets[line_number - 1]
        if line_number in reference_lines:
            continue
        visible_line = list(source_line)
        line_end = line_start + len(source_line)
        for start, end in excluded_ranges:
            overlap_start = max(start, line_start)
            overlap_end = min(end, line_end)
            if overlap_start < overlap_end:
                visible_line[overlap_start - line_start : overlap_end - line_start] = [
                    " "
                ] * (overlap_end - overlap_start)
        visible_text = "".join(visible_line)
        match = suspicious_override_match(visible_text)
        if not match or EXPLANATORY_CONTEXT.search(visible_text):
            continue
        findings.append(
            make_finding(
                file,
                line_number,
                match.start() + 1,
                "PT006",
                Severity.MEDIUM,
                "Direct prompt or instruction override language detected",
                source_line,
            )
        )

    return findings
