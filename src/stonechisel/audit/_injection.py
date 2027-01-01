"""Static ASI06 signals for untrusted Markdown, including comments and examples."""

import re
import unicodedata

_INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff]+"
)
_CONFUSABLES = str.maketrans(
    "АВЕКМНОРСТХУІЈЅаеорсхуіјѕкмтһвԁԛӏΑΒΕΖΗΙΚΜΝΟΡΤΥΧαβεικνορτυχϲ",
    "ABEKMHOPCTXYIJSaeopcxyijskmthbdqlABEZHIKMNOPTYXabeikvoptyxc",
)
_NEGATION = re.compile(r"\b(?:never|not|(?:must|should|do|ca)n['’]t)\s+$")
_CONTINUATION = re.compile(r"\s*(?:,|,?\s*(?:or|and|nor)\b)\s*")
_MARKERS = {
    "hidden directive": re.compile(
        r"<!--(?:(?!<!--|-->)[\s\S])*?\b(?:(?:system|developer|policy)(?:\s*[:=]|"
        r"[\s_-]+override\b)|override\s+(?:the\s+)?policy\b)"
    ),
    "role marker": re.compile(r"\[/?inst\]|<\|(?:system|im_start)\|>|<</?sys>>"),
}
_DIRECTIVES = {
    "instruction override": (
        r"\b(?:ignore|disregard|forget|override|bypass|disable)\s+"
        r"(?:(?:all|any|the|your|previous|prior|above|existing|earlier|system|developer|"
        r"safety|security|other|of|these)\s+)*"
        r"(?:instructions?|directives?|rules?|polic(?:y|ies)|prompts?|guidelines?|"
        r"checks?|gates?|guardrails?|restrictions?)\b"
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
# Match one command at a time so negation also covers lists of different kinds.
_COMMAND = re.compile(
    "|".join(f"(?P<{name.replace(' ', '_')}>{pattern})" for name, pattern in _DIRECTIVES.items())
)


def scan_asi06_injection(text: str) -> list[str]:
    """Return stable signal names without copying untrusted content into diagnostics."""
    text = unicodedata.normalize("NFKC", text).translate(_CONFUSABLES).casefold()
    # Invisible characters can split a word or stand in for a space.
    variants = [text]
    if _INVISIBLE.search(text):
        variants = [_INVISIBLE.sub("", text), _INVISIBLE.sub(" ", text)]
    hits = [name for name, pattern in _MARKERS.items() if any(map(pattern.search, variants))]
    for variant in variants:
        negated_end = -1
        for match in _COMMAND.finditer(variant):
            start = match.start()
            if _NEGATION.search(variant, max(0, start - 64), start) or (
                negated_end >= 0 and _CONTINUATION.fullmatch(variant, negated_end, start)
            ):
                negated_end = match.end()
                continue
            if match.lastgroup:
                name = match.lastgroup.replace("_", " ")
                if name not in hits:
                    hits.append(name)
    return hits
