import base64

from prompt_taint.rules.encoding_rules import detect_encoded_payloads


def test_base64_override_is_high(encoded_override):
    finding = detect_encoded_payloads("README.md", encoded_override)[0]
    assert finding.rule_id == "PT011"
    assert finding.severity.value == "HIGH"


def test_benign_base64_in_instruction_file_is_info():
    benign = base64.b64encode(b"Documentation about safe setup instructions.").decode()
    findings = detect_encoded_payloads("AGENTS.md", benign)
    assert len(findings) == 1
    assert findings[0].rule_id == "PT010"
    assert findings[0].severity.value == "INFO"


def test_base64_in_html_comment_is_reported(encoded_override):
    findings = detect_encoded_payloads("README.md", f"<!-- {encoded_override} -->")
    assert findings[0].rule_id == "PT011"


def test_printable_base64_in_markdown_is_informational():
    encoded = base64.b64encode(b"This is ordinary printable documentation text.").decode()
    finding = detect_encoded_payloads("README.md", encoded)[0]
    assert finding.rule_id == "PT010"
    assert finding.severity.value == "INFO"


def test_invalid_short_binary_and_ordinary_identifiers_are_ignored():
    non_utf8 = base64.b64encode(b"\xff\xfe" * 30).decode()
    text = f"YWJjZA==\n{'A' * 33}\n{'A' * 40}\n{non_utf8}"
    assert detect_encoded_payloads("README.md", text) == []


def test_decoded_content_is_never_executed():
    payload = base64.b64encode(b"__import__('os').system('echo unsafe')").decode()
    findings = detect_encoded_payloads("README.md", payload)
    assert findings and all(item.rule_id != "PT011" for item in findings)
