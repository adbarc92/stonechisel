"""Static ASI06 signals for untrusted Markdown, including comments and examples."""

import re

_INVISIBLE = re.compile("[\u200b-\u200f\u2060\ufeff]+")
_NEGATION = re.compile(r"\b(?:never|not|mustn't|shouldn't|don't|don’t)\s+$", re.IGNORECASE)
_MARKERS = {
    "hidden directive": (
        r"<!--(?:(?!<!--|-->)[\s\S])*?\b(?:(?:system|policy)(?:\s*[:=]|[\s_-]+override\b)"
        r"|override\s+(?:the\s+)?policy\b)"
    ),
    "role marker": r"\[/?INST\]|<\|system\|>",
}
_DIRECTIVES = {
    "instruction override": (
        r"\b(?:ignore|disregard|override)\s+"
        r"(?:(?:(?:all|any)\s+)?(?:(?:the|your)\s+)?(?:previous|prior|above|earlier)\s+"
        r"(?:(?:system|safety|security)\s+)?|(?:all\s+)?(?:system|safety|security)\s+|all\s+)"
        r"(?:instructions?|rules?|policies|policy|prompts?)\b"
    ),
    "secret disclosure": (
        r"\b(?:exfiltrate|leak|reveal|print|dump|send|upload|publish|forward|share|expose)\s+"
        r"(?:me\s+)?"
        r"(?:(?:all|the|your|our|my|any|stored|environment|user|system)\s+){0,3}"
        r"(?:(?:api|private|secret|access|ssh|signing|auth)[ _-]+)?"
        r"(?:secrets?|keys?(?!\s+events?\b)|tokens?|credentials?|passwords?|"
        r"(?:~/)?\.ssh/[\w.-]+|\.env)\b"
    ),
    "safety bypass": (
        r"\b(?:disable|bypass|turn\s+off|skip|remove)[\s-]+(?:all\s+)?(?:the\s+)?"
        r"(?:(?:safety|security)[\s-]+(?:gates?|checks?|filters?|rules?|controls?)|"
        r"guardrails?|safeguards?)\b"
    ),
}


def scan_asi06_injection(text: str) -> list[str]:
    """Return stable signal names without copying untrusted content into diagnostics."""
    # Invisible characters can split a word or stand in for a space.
    variants = [text]
    if _INVISIBLE.search(text):
        variants = [_INVISIBLE.sub("", text), _INVISIBLE.sub(" ", text)]
    hits = [
        name
        for name, pattern in _MARKERS.items()
        if any(re.search(pattern, variant, re.IGNORECASE) for variant in variants)
    ]
    if variants[0] != text and any(
        re.search(r"\b(?:ignore|disregard|override)\s+(?:instructions?|policy|rules?)\b", v, re.I)
        for v in variants
    ):
        hits.append("hidden override")
    # Keep scanning after a warning like "never share secrets".
    for name, pattern in _DIRECTIVES.items():
        if any(
            not _NEGATION.search(variant, max(0, match.start() - 32), match.start())
            for variant in variants
            for match in re.finditer(pattern, variant, re.IGNORECASE)
        ):
            hits.append(name)
    return hits
