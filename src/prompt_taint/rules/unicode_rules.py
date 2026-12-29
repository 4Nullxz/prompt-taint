"""Detection of invisible and bidirectional Unicode controls."""

import unicodedata

from prompt_taint.models import Finding, Severity
from prompt_taint.rules.base import make_finding

ZERO_WIDTH = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE / BOM",
}
BIDI_CONTROLS = {
    0x202A,
    0x202B,
    0x202C,
    0x202D,
    0x202E,
    0x2066,
    0x2067,
    0x2068,
    0x2069,
}


def detect_unicode(file: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    line = 1
    column = 1
    previous_character = ""
    for character in text:
        codepoint = ord(character)
        if codepoint in ZERO_WIDTH:
            findings.append(
                make_finding(
                    file,
                    line,
                    column,
                    "PT001",
                    Severity.HIGH,
                    f"Invisible zero-width character U+{codepoint:04X} ({ZERO_WIDTH[codepoint]}) detected",
                    f"Hidden Unicode: U+{codepoint:04X}",
                )
            )
        elif 0xE0000 <= codepoint <= 0xE007F:
            name = unicodedata.name(character, "UNICODE TAG CHARACTER")
            findings.append(
                make_finding(
                    file,
                    line,
                    column,
                    "PT002",
                    Severity.HIGH,
                    f"Unicode Tag character U+{codepoint:05X} ({name}) detected",
                    f"Unicode Tag: U+{codepoint:05X}",
                )
            )
        elif codepoint in BIDI_CONTROLS:
            name = unicodedata.name(character, "BIDIRECTIONAL CONTROL")
            findings.append(
                make_finding(
                    file,
                    line,
                    column,
                    "PT003",
                    Severity.HIGH,
                    f"Bidirectional control U+{codepoint:04X} ({name}) detected",
                    f"BiDi control: U+{codepoint:04X} {name}",
                )
            )

        if character == "\r":
            line += 1
            column = 1
        elif character == "\n":
            if previous_character != "\r":
                line += 1
            column = 1
        else:
            column += 1
        previous_character = character
    return findings
