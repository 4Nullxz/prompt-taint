"""Terminal-safe Rich rendering."""

import sys
from collections import Counter

from prompt_taint.models import Severity
from prompt_taint.rules.base import sanitize_snippet
from prompt_taint.scanner import ScanResult

SEVERITY_STYLES = {
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def render_terminal(
    result: ScanResult,
    *,
    quiet: bool = False,
    verbose: bool = False,
    no_color: bool = False,
) -> None:
    """Render sanitized findings; snippets are never parsed as Rich markup."""
    active = [finding for finding in result.findings if not finding.suppressed]
    if not quiet:
        print("PROMPT-TAINT SECURITY SCAN")
        print(f"\nScanning: {sanitize_snippet(result.target)}")
        print(f"Files scanned: {result.files_scanned}")
        print(f"Files skipped: {result.files_skipped}")
        counts = Counter(finding.severity.value for finding in active)
        print("\nFindings:")
        for severity in Severity:
            print(f"{severity.value}: {counts[severity.value]}")

    if active:
        try:
            from rich.console import Console
            from rich.table import Table
            from rich.text import Text

            table = Table(show_header=True, header_style="bold")
            for heading in (
                "File",
                "Line",
                "Rule ID",
                "Severity",
                "Description",
                "Sanitized Snippet",
            ):
                table.add_column(heading, overflow="fold")
            for finding in active:
                table.add_row(
                    Text(sanitize_snippet(finding.file)),
                    str(finding.line),
                    finding.rule_id,
                    Text(finding.severity.value, style=SEVERITY_STYLES[finding.severity]),
                    Text(finding.message),
                    Text(finding.snippet),
                )
            Console(
                file=sys.stdout,
                no_color=no_color,
                highlight=False,
                markup=False,
                force_terminal=False if no_color else None,
            ).print(table)
        except ImportError:
            for finding in active:
                print(
                    f"{sanitize_snippet(finding.file)}:{finding.line}:{finding.column} "
                    f"{finding.rule_id} {finding.severity.value} "
                    f"{finding.message} | {finding.snippet}"
                )
    elif not quiet:
        print("\nNo suspicious content detected.")

    if verbose and result.skipped_files:
        print("\nSkipped files:", file=sys.stderr)
        for path, reason in result.skipped_files:
            print(f"  {sanitize_snippet(path)}: {sanitize_snippet(reason)}", file=sys.stderr)

    if not quiet:
        print("\nScan completed.")
