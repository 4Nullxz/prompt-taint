"""Command-line interface."""

import argparse
import sys

from prompt_taint import __version__
from prompt_taint.reporting.json_report import to_json
from prompt_taint.reporting.terminal import render_terminal
from prompt_taint.rules.base import sanitize_snippet
from prompt_taint.scanner import scan_path


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prompt-taint",
        description="Offline static analysis for suspicious AI-agent instructions.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan a file or directory")
    scan.add_argument("path", help="file or directory to scan")
    scan.add_argument("--json", action="store_true", help="write machine-readable JSON to stdout")
    scan.add_argument("--quiet", action="store_true", help="suppress summary and no-findings message")
    scan.add_argument("--verbose", action="store_true", help="show skipped-file diagnostics on stderr")
    scan.add_argument("--no-color", action="store_true", help="disable terminal colors")
    scan.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command != "scan":
        parser.error("a command is required")
    try:
        result = scan_path(args.path)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"prompt-taint: {sanitize_snippet(str(error))}", file=sys.stderr)
        return 2

    if args.json:
        try:
            print(to_json(result))
        except (TypeError, ValueError) as error:
            print(
                f"prompt-taint: could not serialize scan result: {sanitize_snippet(str(error))}",
                file=sys.stderr,
            )
            return 2
    else:
        render_terminal(result, quiet=args.quiet, verbose=args.verbose, no_color=args.no_color)

    return int(any(finding.severity.value == "HIGH" and not finding.suppressed for finding in result.findings))


if __name__ == "__main__":
    raise SystemExit(main())
