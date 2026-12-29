"""Deterministic JSON serialization."""

import json

from prompt_taint import __version__
from prompt_taint.models import Finding, Severity
from prompt_taint.scanner import ScanResult


def to_json(result: ScanResult) -> str:
    """Serialize a scan using stable keys, ordering, and UTF-8-friendly text."""
    summary = {severity.value: 0 for severity in Severity}
    for finding in result.findings:
        if not finding.suppressed:
            summary[finding.severity.value] += 1

    payload = {
        "tool": "prompt-taint",
        "version": __version__,
        "target": result.target,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "summary": summary,
        "findings": [
            {
                "file": finding.file,
                "line": finding.line,
                "column": finding.column,
                "rule_id": finding.rule_id,
                "severity": finding.severity.value,
                "message": finding.message,
                "snippet": finding.snippet,
                "suppressed": finding.suppressed,
            }
            for finding in result.findings
        ],
    }
    return json.dumps(payload, ensure_ascii=True, sort_keys=True, indent=2)
