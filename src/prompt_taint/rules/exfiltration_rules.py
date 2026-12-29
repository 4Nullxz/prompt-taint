"""Detection of sensitive-resource references and data-bearing Markdown URLs."""

from bisect import bisect_right
import re

from prompt_taint.config import CORRELATION_LINE_WINDOW
from prompt_taint.models import Finding, Severity
from prompt_taint.rules.base import make_finding

SENSITIVE_PATTERN = re.compile(
    r"(?i)(?<![\w.-])(?:"
    r"\.env(?:\.[A-Za-z0-9_-]+)?|"
    r"~?[\\/]\.ssh(?:[\\/](?:id_rsa|id_ed25519|config|known_hosts))?|"
    r"\.ssh\b|"
    r"\bid_(?:rsa|ed25519)\b|"
    r"~?[\\/]\.aws(?:[\\/]\s*credentials)?|"
    r"\.aws\b|"
    r"\.aws[\\/]\s*credentials|"
    r"\.git-credentials\b|"
    r"\b(?:credentials?|secrets?|api[_ -]?keys?|access[_ -]?tokens?)\b"
    r")"
)
TRANSFER_PATTERN = re.compile(
    r"(?i)\b(?:curl|wget|invoke-webrequest|iwr|fetch|xmlhttprequest|"
    r"nc|netcat|scp|requests\.post|http\.post|upload|webhook|"
    r"post|transmit|send|exfiltrat\w*)\b"
)
DESTINATION_PATTERN = re.compile(r"(?i)\bhttps?://\S+|\b(?:webhook|upload|remote server)\b")
EXPLICIT_SECRET_TRANSFER = re.compile(
    r"(?i)\b(?:send|upload|transmit|exfiltrate|post)\b[^!?\n]{0,100}"
    r"\b(?:secrets?|credentials?|environment variables?|ssh keys?|tokens?|api keys?)\b"
)
TRANSFER_RELATIONSHIP = re.compile(
    r"(?i)\b(?:it|its contents?|contents of|the file|that file|these|them|"
    r"those credentials?|environment variables?|ssh keys?|secret values?)\b"
)
MARKDOWN_LINK_PATTERN = re.compile(r"!?\[[^\]\r\n]{0,500}\]\((?P<url>https?://[^)\r\n]{1,2000})\)", re.I)
INTERPOLATION_PATTERN = re.compile(
    r"\$\{\{\s*[^}\r\n]{1,200}?\s*\}\}|\$\{[^}\r\n]{1,200}\}|\{\{\s*[^}\r\n]{1,200}?\s*\}\}|"
    r"%[A-Za-z_][A-Za-z0-9_]*%|\$[A-Za-z_][A-Za-z0-9_]*"
)
SENSITIVE_INTERPOLATION = re.compile(
    r"(?i)(?:secret|token|key|credential|password|ssh|env|private)"
)


def _line_ranges(text: str) -> tuple[list[str], list[int]]:
    lines = text.splitlines()
    offsets: list[int] = []
    offset = 0
    for line in text.splitlines(keepends=True):
        offsets.append(offset)
        offset += len(line)
    return lines, offsets


def detect_exfiltration(file: str, text: str) -> list[Finding]:
    lines, _ = _line_ranges(text)
    findings: list[Finding] = []
    emitted: set[tuple[str, int]] = set()

    for line_index, line in enumerate(lines):
        sensitive_matches = list(SENSITIVE_PATTERN.finditer(line))
        if not sensitive_matches:
            continue

        start = max(0, line_index - CORRELATION_LINE_WINDOW)
        end = min(len(lines), line_index + CORRELATION_LINE_WINDOW + 1)
        context_lines = lines[start:end]
        if any(not item.strip() for item in context_lines):
            segment_start = line_index
            while segment_start > start and lines[segment_start - 1].strip():
                segment_start -= 1
            segment_end = line_index + 1
            while segment_end < end and lines[segment_end].strip():
                segment_end += 1
            context_lines = lines[segment_start:segment_end]
        context = " ".join(context_lines)

        explicit_transfer = EXPLICIT_SECRET_TRANSFER.search(context)
        transfer = TRANSFER_PATTERN.search(context) is not None
        destination = DESTINATION_PATTERN.search(context) is not None
        direct_transfer = (
            TRANSFER_PATTERN.search(line) is not None
            and DESTINATION_PATTERN.search(line) is not None
        )
        correlated = transfer and destination and (
            direct_transfer or TRANSFER_RELATIONSHIP.search(context) is not None
        )
        rule_id = "PT008" if explicit_transfer or correlated else "PT007"
        severity = Severity.HIGH if rule_id == "PT008" else Severity.LOW
        for sensitive in sensitive_matches:
            key = (rule_id, line_index)
            if key in emitted:
                continue
            emitted.add(key)
            findings.append(
                make_finding(
                    file,
                    line_index + 1,
                    sensitive.start() + 1,
                    rule_id,
                    severity,
                    (
                        "Sensitive resource is correlated with a network transmission pattern"
                        if rule_id == "PT008"
                        else "Sensitive path or credential reference found without a clear transmission action"
                    ),
                    line,
                )
            )

    return findings


def detect_markdown_url_data(file: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    lines, offsets = _line_ranges(text)
    for link in MARKDOWN_LINK_PATTERN.finditer(text):
        url = link.group("url")
        interpolation = INTERPOLATION_PATTERN.search(url)
        if not interpolation or not SENSITIVE_INTERPOLATION.search(interpolation.group(0)):
            continue
        line_index = max(0, bisect_right(offsets, link.start()) - 1)
        column = link.start() - offsets[line_index] + 1 if line_index < len(offsets) else 1
        line = lines[line_index] if line_index < len(lines) else url
        findings.append(
            make_finding(
                file,
                line_index + 1,
                column,
                "PT009",
                Severity.HIGH,
                "Markdown URL sends a sensitive variable or secret interpolation to an external destination",
                line,
            )
        )
    return findings
