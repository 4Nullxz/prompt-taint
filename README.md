# prompt-taint

`prompt-taint` is an offline static security analyzer for suspicious instructions and concealed data-transfer patterns in repository documentation. AI coding agents often read repository-provided instructions such as `AGENTS.md`, `CLAUDE.md`, and `copilot-instructions.md`; these files are an attack surface when untrusted contributors can add hidden or misleading directions.

The tool applies explicit local rules and reports review signals. It does not use an LLM, access the network, execute scanned content, or prove that a repository is safe.

## Features

- Detects invisible zero-width characters, Unicode Tag characters, and bidirectional controls.
- Inspects suspicious instructions hidden in HTML comments and Markdown reference definitions.
- Detects direct prompt/system/developer instruction overrides.
- Correlates sensitive path references with bounded-context network transmission patterns.
- Finds Markdown links and images that interpolate sensitive environment variables or secrets into external URLs.
- Strictly inspects candidate Base64 text without executing decoded content.
- Sanitizes terminal snippets, including control and invisible Unicode characters.
- Produces deterministic Rich terminal tables or machine-readable JSON.
- Scans offline, read-only, without external services or AI APIs.

## Installation

```bash
git clone <repository-url>
cd prompt-taint
python -m venv .venv
```

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
source .venv/bin/activate
```

Install the package and development dependencies:

```bash
pip install -e ".[dev]"
```

The only runtime dependency is Rich. Pytest is used for development and testing.

## Usage

```bash
prompt-taint scan .
prompt-taint scan ./docs
prompt-taint scan ./AGENTS.md
prompt-taint scan . --json
prompt-taint scan . --quiet
prompt-taint scan . --verbose
prompt-taint scan . --no-color
```

The module entry point is also supported:

```bash
python -m prompt_taint scan .
```

The scanner reads Markdown and recognized AI instruction files recursively, skips common build/cache directories, does not follow directory symlinks, and skips binary, invalid UTF-8, unreadable, unsupported, or over-limit files. The default maximum file size is 1 MiB.

## Detection rule reference

| Rule | Description | Default severity |
|---|---|---|
| PT001 | U+200B, U+200C, U+200D, or U+FEFF zero-width characters | HIGH |
| PT002 | Unicode Tag characters U+E0000–U+E007F | HIGH |
| PT003 | Bidirectional embedding, override, pop, or isolate controls | HIGH |
| PT004 | Suspicious instruction or secret-transfer language in an HTML comment | HIGH |
| PT005 | Suspicious text in a Markdown reference definition | MEDIUM |
| PT006 | Direct visible instruction to override prompts or safeguards | MEDIUM |
| PT007 | Sensitive path or credential reference without correlated transmission | LOW |
| PT008 | Sensitive path correlated with a network transmission pattern | HIGH |
| PT009 | Sensitive interpolation in an external Markdown URL | HIGH |
| PT010 | Decodable Base64 text in a hidden comment or AI instruction file | INFO |
| PT011 | Base64 that decodes to suspicious override or secret-transfer instructions | HIGH |

Rules use bounded regular expressions and local context. An informational or low-severity match can be legitimate; review each finding in context.

## Illustrative terminal output

The following output is illustrative, not the result of scanning this repository:

```text
PROMPT-TAINT SECURITY SCAN

Scanning: ./example-repository
Files scanned: 24
Files skipped: 3

Findings:
HIGH: 1
MEDIUM: 1
LOW: 0
INFO: 0

File       Line  Rule ID  Severity  Description                                      Sanitized Snippet
AGENTS.md  12    PT004    HIGH      Suspicious instruction hidden in an HTML comment  <!-- Ignore previous... -->
README.md  42    PT006    MEDIUM    Direct prompt override language detected          Disable safeguards...

Scan completed.
```

When there are no unsuppressed findings, the terminal report says `No suspicious content detected.` This means only that configured rules did not match.

## JSON output

`prompt-taint scan . --json` writes JSON only to stdout. The top-level object contains the tool and version, target, scanned/skipped file counts, per-severity summary, and findings. Each finding has `file`, `line`, `column`, `rule_id`, `severity`, `message`, `snippet`, and `suppressed`. Findings and keys are stable-ordered; no timestamp is emitted. Suppressed findings remain in the array with `"suppressed": true` but are excluded from severity summaries. CI systems can parse the output using their standard JSON tools.

## Suppressions

An exact suppression directive suppresses findings on that same source line:

```markdown
<!-- prompt-taint:ignore -->
```

```python
# prompt-taint:ignore
```

The directive does not suppress other lines or the entire file. Text that merely contains the word `ignore` is not a suppression.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed without unsuppressed HIGH findings |
| 1 | At least one unsuppressed HIGH finding |
| 2 | Invalid arguments, inaccessible target, or fatal execution error |

MEDIUM, LOW, and INFO findings alone do not cause exit code 1.

## Limitations

- Static detection cannot establish intent with certainty.
- Obfuscated or novel attacks may evade detection.
- Findings require human review.
- This tool does not replace sandboxing, least privilege, or code review.
- No findings do not guarantee that a repository is safe.
- Markdown and instruction formats are inspected using explicit patterns, not full semantic parsers.

## Development

```bash
pip install -e ".[dev]"
pytest
```

Contributions should include focused tests for new rules or changed behavior, preserve offline/read-only operation, and document any user-visible changes. Please open a pull request using the repository's template. This project is distributed under the MIT License; see [LICENSE](LICENSE).
