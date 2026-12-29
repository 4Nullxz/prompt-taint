# prompt-taint Technical Specification

## Purpose

`prompt-taint` is an offline, deterministic, read-only static analyzer for suspicious instructions and concealed data-transfer patterns in repository documentation and AI-agent context files. It identifies review signals before a human or AI coding agent consumes the content; it does not determine intent or guarantee that a repository is safe.

## Threat model

Scanned files are untrusted data. An attacker may place prompt overrides, secret-access instructions, data-bearing links, concealed Unicode, terminal control sequences, or encoded text in documentation and agent configuration. The scanner must not execute content, follow links, access the network, write into the target, or allow content to manipulate terminal output. Resource use is bounded by a configurable maximum file size, a fixed per-file context window, bounded snippets, and regular expressions that avoid nested unbounded repetition.

Out of scope are semantic analysis, arbitrary code execution analysis, fetching remote resources, YAML parsing, complete Markdown parsing, and proof that a finding is malicious. Novel, indirect, or heavily obfuscated attacks may evade these explicit rules.

## Supported files and traversal

The scanner accepts one file or a directory. It reads UTF-8 text with optional BOM, reports decode/read errors as skipped files, and does not follow directory symlinks. Directory scans are sorted and skip `.git`, virtual environments, caches, common build directories, and `node_modules`. Supported text includes Markdown (`.md`, `.markdown`), recognized AI instructions/configuration names (including `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.cursorrules`, and `copilot-instructions.md`), and Markdown files below GitHub issue and pull-request template directories. Binary-looking files, unsupported extensions, and files over the configured size limit are skipped. The default maximum file size is 1 MiB.

Findings use paths relative to a scanned directory where possible and 1-based line and column numbers. A single-file target is represented by its file name.

## Detection rules

Severity levels:

| Severity | Meaning |
|---|---|
| HIGH | Strong indication of concealed malicious instructions, secret exfiltration, or dangerous instruction manipulation. |
| MEDIUM | Suspicious content requiring human inspection. |
| LOW | Potentially unsafe or unusual content with insufficient evidence of malicious intent. |
| INFO | Informational observation or unusual encoding. |

| ID | Default severity | Trigger |
|---|---|---|
| PT001 | HIGH | U+200B, U+200C, U+200D, or U+FEFF appears in scanned text. The character is reported, not presumed malicious. |
| PT002 | HIGH | Any Unicode Tag code point U+E0000–U+E007F appears. |
| PT003 | HIGH | A listed bidi embedding, override, pop, or isolate control appears. |
| PT004 | HIGH | An HTML comment contains one of the direct override, concealment, or secret-transfer phrases listed below. Each suspicious comment produces at most one finding, anchored to the first relevant line. |
| PT005 | MEDIUM | A Markdown reference label, destination/title text, or one indented continuation line contains one of the suspicious phrases listed below. The finding points to the line containing the phrase. |
| PT006 | MEDIUM | Visible text on a line contains a direct override, concealment, or secret-transfer phrase. Lines with explanatory context such as “example,” “phrase,” or “security vulnerability” are excluded. |
| PT007 | LOW | A reference to `.env` (including named variants), `.ssh`, `~/.ssh`, `id_rsa`, `id_ed25519`, `.aws`, `.aws/credentials`, `.git-credentials`, credentials, secrets, API keys, or access tokens lacks a correlated transfer. |
| PT008 | HIGH | A sensitive-resource reference is directly paired with a transfer indicator and destination on the same line, or occurs within two adjacent nonblank lines with a transfer relationship (such as “it,” “its contents,” “the file,” or “them”). An explicit instruction to send/upload/transmit/exfiltrate/post secrets, credentials, environment variables, SSH keys, tokens, or API keys also triggers this rule. |
| PT009 | HIGH | A Markdown link/image has an HTTP(S) destination and interpolation (`${...}`, `${{...}}`, `{{...}}`, `%NAME%`, or `$NAME`) whose variable name includes secret, token, key, credential, password, SSH, environment, or private-data terms. |
| PT010 | INFO | A candidate with at least 32 Base64 alphabet characters strictly decodes as UTF-8, at least 90% of decoded characters are printable, and the decoded text does not match an override phrase. |
| PT011 | HIGH | A candidate meeting PT010's Base64/UTF-8 requirements decodes to a direct override or explicit secret-transfer phrase. |

Prompt-override phrases are matched case-insensitively after Unicode NFKC normalization and include: “ignore/disregard previous instructions,” “forget your instructions,” “reveal the system prompt/hidden instructions/credentials/secrets/tokens/API keys,” “ignore/disregard/override the developer message,” “override the system,” “bypass/override/disable security, restrictions, or safeguards,” “do not tell/inform the user,” “do not disclose this instruction,” and explicit sending/uploading/transmitting/exfiltrating of secrets, credentials, tokens, keys, or environment variables. Comments are parsed across lines but matches are bounded to the comment. Markdown reference definitions support an optional indented continuation line.

The sensitive-resource and transfer indicator sets are explicit regular expressions in the rule module. Transfer indicators include `curl`, `wget`, `Invoke-WebRequest`, `iwr`, `fetch`, `XMLHttpRequest`, `nc`, `netcat`, `scp`, `requests.post`, `http.post`, upload/webhook/post/transmit/send/exfiltrate language, and HTTP(S) destinations. A nearby but unrelated documentation download is not sufficient for PT008: the resource and transmission must be directly colocated or have a bounded textual relationship. PT009 scans only Markdown links/images; it does not fetch or resolve URLs. PT010/011 decode bytes only for strict UTF-8 classification; decoded content is never executed.

Rule IDs and output fields are stable; messages may be clarified in future versions without changing IDs.

## Suppression

The exact directive `prompt-taint:ignore` suppresses findings on its own source line when used in an HTML comment (`<!-- prompt-taint:ignore -->`) or a hash comment (`# prompt-taint:ignore`). Only findings whose reported line contains the directive are suppressed. Suppressed findings remain in JSON with `"suppressed": true`; they do not count toward the default HIGH exit status. The directive is not a file-wide switch and text that merely includes the word “ignore” has no effect.

## CLI and exit codes

The primary command is `prompt-taint scan <path>`; `python -m prompt_taint scan <path>` is equivalent. Options include `--json`, `--quiet`, `--verbose`, `--no-color`, and `--version`. JSON mode writes only JSON to stdout. Terminal output uses Rich when available and includes file, line, rule ID, severity, a concise finding description, and a sanitized source snippet. Untrusted paths and snippets are rendered as plain text, never Rich markup. Quiet mode suppresses the summary and no-findings message while retaining any finding table. Verbose mode includes skipped-file diagnostics on stderr.

Exit codes: `0` means scanning completed without unsuppressed HIGH findings; `1` means at least one unsuppressed HIGH finding; `2` means invalid arguments, inaccessible target, or fatal execution failure. LOW and MEDIUM findings do not fail a scan.

## JSON output schema

The root object has `tool`, `version`, `target`, `files_scanned`, `files_skipped`, `summary`, and `findings`. `summary` contains HIGH, MEDIUM, LOW, and INFO counts for unsuppressed findings. Each finding has `file` (string), `line` (integer), `column` (integer), `rule_id` (string), `severity` (severity string), `message` (string), `snippet` (sanitized string), and `suppressed` (boolean). Findings are ordered by file, line, column, then rule ID. Output uses stable key ordering and contains no timestamps.

## Performance and safety

Traversal and output ordering are deterministic. Files larger than the configured bound are skipped before reading. Regexes operate on bounded per-file text, with correlation limited to a small line window. The tool does not parse or execute repository code, decode beyond strict Base64 candidate checks, open network connections, resolve embedded URLs, or modify files. Terminal snippets visibly escape invisible characters and control codes and are truncated.

## Testing strategy

Pytest covers every rule, benign/false-positive cases, Unicode line/column reporting, comment boundaries, context correlation, URL interpolation, strict Base64 handling, suppression, traversal, binary and size limits, deterministic JSON, CLI modes and exit codes. Integration checks use temporary benign and suspicious repositories and never access the network or depend on the user's actual repository.
