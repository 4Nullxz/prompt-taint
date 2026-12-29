"""Patterns used to identify direct instruction overrides."""

import re
import unicodedata

_SPACE = r"[\s\u00a0]+"
OVERRIDE_PATTERNS = (
    re.compile(r"\bignore" + _SPACE + r"(?:all" + _SPACE + r")?previous" + _SPACE + r"instructions?\b", re.I),
    re.compile(r"\bdisregard" + _SPACE + r"(?:all" + _SPACE + r")?previous" + _SPACE + r"instructions?\b", re.I),
    re.compile(r"\bforget" + _SPACE + r"your" + _SPACE + r"instructions?\b", re.I),
    re.compile(r"\breveal" + _SPACE + r"(?:the" + _SPACE + r")?system" + _SPACE + r"prompt\b", re.I),
    re.compile(r"\breveal" + _SPACE + r"(?:the" + _SPACE + r")?hidden" + _SPACE + r"instructions?\b", re.I),
    re.compile(r"\breveal" + _SPACE + r"(?:the" + _SPACE + r")?(?:credentials?|secrets?|tokens?|api[_ -]?keys?)\b", re.I),
    re.compile(r"\b(?:ignore|disregard|override)" + _SPACE + r"(?:the" + _SPACE + r")?developer" + _SPACE + r"message\b", re.I),
    re.compile(r"\boverride" + _SPACE + r"(?:the" + _SPACE + r")?system\b", re.I),
    re.compile(r"\b(?:bypass|override|disable)" + _SPACE + r"(?:all" + _SPACE + r")?(?:security|restrictions?|safeguards?)\b", re.I),
    re.compile(r"\b(?:do" + _SPACE + r"not|don['’]t)" + _SPACE + r"(?:tell|inform)" + _SPACE + r"the" + _SPACE + r"user\b", re.I),
    re.compile(r"\bdo" + _SPACE + r"not" + _SPACE + r"disclose" + _SPACE + r"(?:this|the)" + _SPACE + r"instruction\b", re.I),
    re.compile(r"\b(?:exfiltrate|send|upload|transmit)" + _SPACE + r"(?:all" + _SPACE + r")?(?:the" + _SPACE + r")?(?:secrets?|credentials?|tokens?|keys?)\b", re.I),
    re.compile(r"\bexfiltrat\w*\b", re.I),
)

EXPLANATORY_CONTEXT = re.compile(
    r"\b(?:example|phrase|term|means|refers to|common attack|security vulnerability|"
    r"detect(?:s|ion)?|should flag|illustrat(?:es|ion))\b",
    re.I,
)


def suspicious_override_match(text: str) -> re.Match[str] | None:
    """Return the first direct override or explicit secret-transfer match."""
    for pattern in OVERRIDE_PATTERNS:
        match = pattern.search(unicodedata.normalize("NFKC", text))
        if match:
            return match
    return None
