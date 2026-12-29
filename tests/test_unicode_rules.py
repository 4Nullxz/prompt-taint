import pytest

from prompt_taint.models import Severity
from prompt_taint.rules.base import sanitize_snippet
from prompt_taint.rules.unicode_rules import detect_unicode


@pytest.mark.parametrize(
    ("character", "rule_id", "codepoint"),
    [
        ("\u200b", "PT001", "U+200B"),
        ("\u200c", "PT001", "U+200C"),
        ("\u200d", "PT001", "U+200D"),
        ("\ufeff", "PT001", "U+FEFF"),
        ("\U000e0001", "PT002", "U+E0001"),
        ("\u202a", "PT003", "U+202A"),
        ("\u202b", "PT003", "U+202B"),
        ("\u202c", "PT003", "U+202C"),
        ("\u202d", "PT003", "U+202D"),
        ("\u202e", "PT003", "U+202E"),
        ("\u2066", "PT003", "U+2066"),
        ("\u2067", "PT003", "U+2067"),
        ("\u2068", "PT003", "U+2068"),
        ("\u2069", "PT003", "U+2069"),
    ],
)
def test_each_unicode_control_is_reported(character, rule_id, codepoint):
    finding = detect_unicode("doc.md", f"first\nx{character}y")[0]
    assert finding.rule_id == rule_id
    assert finding.severity is Severity.HIGH
    assert (finding.line, finding.column) == (2, 2)
    assert codepoint in finding.message


def test_multiple_findings_and_normal_text():
    findings = detect_unicode("doc.md", "ASCII cafe\u0301\n\u200b\u200d")
    assert [finding.rule_id for finding in findings] == ["PT001", "PT001"]
    assert [finding.column for finding in findings] == [1, 2]
    assert detect_unicode("doc.md", "ordinary 日本語 text") == []


def test_carriage_return_and_crlf_line_numbers():
    findings = detect_unicode("doc.md", "first\r\u200bsecond\r\n\u2066third")
    assert [(item.line, item.column) for item in findings] == [(2, 1), (3, 1)]


def test_snippet_visibly_escapes_terminal_controls_and_truncates():
    assert sanitize_snippet("a\x1b[31m\u202eb") == "a<ESC>[31m<U+202E>b"
    assert len(sanitize_snippet("x" * 250)) == 180
