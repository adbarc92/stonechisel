"""Deterministic export scrubbing and cumulative disclosure accounting."""

from __future__ import annotations

import json
import math
import re
import unicodedata
from collections import defaultdict
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile

from pydantic import TypeAdapter

from stonechisel.models import QidAttribute, QidFingerprint


class CommonsError(ValueError):
    """A pack cannot safely be released or mounted."""


class QidLedgerCorruptError(CommonsError):
    """Existing release history could not be validated."""


_HOME = r"(?:[a-z]:[\\/]+users[\\/]+|/(?:users|home)/)"
_PATH = re.compile(rf"""(["']){_HOME}[^\r\n]*?\1|{_HOME}[^\s"'<>]+""", re.I)
_EMAIL = re.compile(r"(?<![\w.+%-])[\w.+%-]+@[\w-]+(?:\.[\w-]+)+")
_SECRET = re.compile(
    r"""\b(?:(?!subject_token\b)[\w-]*(?:api[_-]?key|token|secret|password)["']?\s*[:=]\s*["']?"""
    r"""(?:bearer\s+)?|bearer\s+)[^\s"',;<>]+"""
    r"|\b(?:sk[-_]|gh[pousr]_|github_pat_|xox[baprs]-|AKIA|AIza)[\w.-]{8,}"
    r"|\beyJ[\w-]+\.[\w-]+\.[\w-]+",
    re.I,
)


def scrub_text(text: str) -> str:
    """Replace recognized sensitive spans without retaining their original values."""
    text = _PATH.sub("[REDACTED:PATH]", text)
    text = _EMAIL.sub("[REDACTED:EMAIL]", text)
    return _SECRET.sub("[REDACTED:TOKEN]", text)


def _normalize(value: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split())


def compute_qid_risk(attributes: Sequence[QidAttribute]) -> tuple[float, list[QidAttribute]]:
    """Count the highest weight per fact and 0.5 per additional category per subject."""
    unique: dict[tuple[str, str], QidAttribute] = {}
    categories: dict[str, set[str]] = defaultdict(set)
    for attr in attributes:
        value, subject = _normalize(attr.value), _normalize(attr.subject_token)
        key = (attr.category, value)
        categories[subject].add(attr.category)
        previous = unique.get(key)
        if previous is None or (-attr.weight, subject) < (-previous.weight, previous.subject_token):
            unique[key] = attr.model_copy(update={"value": value, "subject_token": subject})
    facts = [unique[key] for key in sorted(unique)]
    synergy = sum(0.5 * (len(group) - 1) for group in categories.values())
    return math.fsum(a.weight for a in facts) + synergy, facts


_LEDGER = TypeAdapter(list[QidFingerprint])


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate ledger field")
    return result


def load_qid_ledger(store_root: Path) -> list[QidFingerprint]:
    """Only an absent ledger initializes empty. Never fill missing fields from defaults."""
    path = store_root / "releases" / "qid-ledger.json"
    try:
        if path.is_symlink():
            raise ValueError("Unexpected ledger link")
        raw = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_keys)
        entries = _LEDGER.validate_python(raw, strict=True)
        if raw != _LEDGER.dump_python(entries, mode="json"):
            raise ValueError("Incomplete ledger entry")
        for entry in entries:
            score, _ = compute_qid_risk(entry.attributes)
            if score != entry.solo_risk_score:
                raise ValueError("Inconsistent QID score")
        return entries
    except FileNotFoundError:
        return []
    except (ValueError, OSError, RecursionError) as exc:
        raise QidLedgerCorruptError(f"Cannot validate {path}") from exc


@contextmanager
def exclusive_directory(directory: Path) -> Iterator[None]:
    """Serialize cooperating writers across the entire check-and-commit operation."""
    if directory.is_symlink() or directory.is_junction():
        raise CommonsError("Unexpected store directory link")
    directory.mkdir(parents=True, exist_ok=True)
    lock = directory / ".commons-lock"
    try:
        lock.mkdir()
    except FileExistsError as exc:
        raise CommonsError("Another Commons operation holds the store lock") from exc
    try:
        yield
    finally:
        lock.rmdir()


def append_qid_ledger(
    store_root: Path, fingerprint: QidFingerprint, *, qid_threshold: float = math.inf
) -> None:
    """Atomically reserve a release's disclosure before exposing any pack files."""
    directory = store_root / "releases"
    with exclusive_directory(directory):
        entries = load_qid_ledger(store_root)
        entries.append(fingerprint)
        score, _ = compute_qid_risk([a for entry in entries for a in entry.attributes])
        if not score <= qid_threshold:
            raise CommonsError(f"Cumulative QID risk {score} exceeds {qid_threshold}")
        with NamedTemporaryFile(dir=directory, delete=False) as stream:
            stream.write(_LEDGER.dump_json(entries))
        Path(stream.name).replace(directory / "qid-ledger.json")
