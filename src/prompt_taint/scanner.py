"""Orchestration of traversal, detection, suppression, and stable ordering."""

from dataclasses import dataclass
from pathlib import Path

from prompt_taint.config import DEFAULT_MAX_FILE_SIZE
from prompt_taint.models import Finding
from prompt_taint.rules import (
    detect_comments_and_overrides,
    detect_encoded_payloads,
    detect_exfiltration,
    detect_markdown_url_data,
    detect_unicode,
)
from prompt_taint.rules.comment_rules import suppression_lines
from prompt_taint.traversal import TraversalResult, discover_files


@dataclass(frozen=True)
class ScanResult:
    target: str
    files_scanned: int
    files_skipped: int
    findings: tuple[Finding, ...]
    skipped_files: tuple[tuple[str, str], ...]


def scan_path(target: str | Path, max_file_size: int = DEFAULT_MAX_FILE_SIZE) -> ScanResult:
    """Scan a file or directory and return deterministic structured findings."""
    target_path = Path(target)
    if target_path.is_symlink():
        raise ValueError(f"Symbolic link targets are not scanned: {target}")
    if not target_path.exists():
        raise FileNotFoundError(f"Target does not exist: {target}")
    if not target_path.is_file() and not target_path.is_dir():
        raise ValueError(f"Target is not a regular file or directory: {target}")

    traversal: TraversalResult = discover_files(target_path, max_file_size)
    findings: list[Finding] = []
    for source in traversal.files:
        file_findings = [
            *detect_unicode(source.relative_path, source.text),
            *detect_comments_and_overrides(source.relative_path, source.text),
            *detect_exfiltration(source.relative_path, source.text),
            *detect_markdown_url_data(source.relative_path, source.text),
            *detect_encoded_payloads(source.relative_path, source.text),
        ]
        suppressed_lines = suppression_lines(source.text)
        for finding in file_findings:
            finding.suppressed = finding.line in suppressed_lines
        findings.extend(file_findings)

    findings.sort(key=lambda finding: (finding.file.casefold(), finding.line, finding.column, finding.rule_id))
    return ScanResult(
        target=str(target),
        files_scanned=len(traversal.files),
        files_skipped=len(traversal.skipped),
        findings=tuple(findings),
        skipped_files=traversal.skipped,
    )
