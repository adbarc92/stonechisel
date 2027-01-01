"""Build the same scanned operations for preview and execution."""

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from stonechisel.audit import scan_asi06_injection
from stonechisel.models import Compartment, OKFMetadata, OnboardItemPlan, TrustState
from stonechisel.models import OnboardAction as Action
from stonechisel.store import render_okf_document

from ._chat import conversations
from ._notes import Vault, parse_note
from ._source import Kind, configured_compartment, files


@dataclass
class Step:
    item: OnboardItemPlan
    data: bytes = b""
    title: str = ""
    evidence: str = ""


def _scope(path: Path, default: Compartment) -> Compartment:
    for segment in path.parts[1:-1]:
        if segment.lower() in Compartment:
            return Compartment(segment.lower())
    return default


def _decision(path: Path) -> bool:
    return path.stem.lower().startswith("adr") or any(
        part.lower() in {"adr", "decisions"} for part in path.parts[:-1]
    )


def _proposal(
    item: OnboardItemPlan, evidence: str, title: str, content: str, hits: list[str]
) -> Step:
    item.action = Action.QUARANTINE_PROPOSAL
    item.target_relpath = None
    item.trust = TrustState.DISPUTED if hits else TrustState.PROPOSED
    item.asi06_signals = hits
    return Step(item, content.encode(), title, evidence)


def _document(
    item: OnboardItemPlan,
    meta: OKFMetadata,
    body: str,
    original: str,
    evidence: str,
    raw: bytes | None = None,
) -> Iterator[Step]:
    """Gate both source and final output, including metadata lost during conversion."""
    meta.compartment = item.compartment
    meta.trust = item.trust
    meta.published = False
    rendered = render_okf_document(meta, body)
    # Keep the offending text visible to Gardener even for metadata-only hits.
    hits: list[str] = []
    content = ""
    for text in (body, original, rendered):
        if signals := scan_asi06_injection(text):
            content = content or text
            hits.extend(hit for hit in signals if hit not in hits)
    if hits:
        if raw is not None:
            yield _archive(item, evidence, raw)
        yield _proposal(item, evidence, meta.title, content, hits)
    elif body or raw is not None:
        yield Step(item, rendered.encode())


def _archive(item: OnboardItemPlan, evidence: str, raw: bytes) -> Step:
    copy = item.model_copy()
    copy.action = Action.COPY_EVIDENCE
    copy.target_relpath = evidence
    copy.trust = TrustState.EXTERNAL
    return Step(copy, raw)


def _chats(
    item: OnboardItemPlan,
    path: Path,
    text: str,
    evidence: str,
    hits: list[str],
    warnings: list[str],
) -> Iterator[Step]:
    flagged = False
    for index, (title, body, record) in enumerate(conversations(path, text, warnings), 1):
        target = f"pages/ai-export/{path.as_posix()}/{index:04d}.md"
        page = item.model_copy()
        page.action = Action.IMPORT_PAGE
        page.target_relpath = target
        meta = OKFMetadata(id=target, title=title, sources=[evidence], type="conversation")
        for step in _document(page, meta, body, record, evidence):
            flagged |= bool(step.item.asi06_signals)
            yield step
    if hits and not flagged:
        yield _proposal(item, evidence, path.stem, text, hits)


def steps(
    source: Path,
    kind: Kind,
    default: Compartment | None,
    warnings: list[str],
    *,
    ingest: bool = False,
) -> Iterator[Step]:
    paths = files(source, warnings)
    imported: set[str] = set()
    base = source if source.is_dir() else source.parent
    vault = Vault(paths) if kind == "obsidian" and not ingest else None
    if default is None:
        if kind == "yourcontext":
            default = configured_compartment(source, warnings)
        elif kind == "obsidian":
            default = Compartment.PERSONAL
        elif kind == "git-markdown":
            default = Compartment.WORK
        else:
            default = Compartment.UNCLASSIFIED

    for path in paths:
        rel = path.as_posix()
        area = path.parts[0]
        archive = kind == "yourcontext" and area in {"10_archive", "30_exports"}
        is_chat = kind == "ai-export"
        config = kind == "yourcontext" and rel == "safe-pull.toml"
        if not ingest and not archive and not config:
            if kind == "yourcontext" and area != "20_context":
                continue
            if is_chat:
                if path.suffix.lower() not in {".json", ".txt", ".md", ".markdown"}:
                    continue
            elif path.suffix.lower() != ".md":
                continue

        item = OnboardItemPlan(
            source_relpath=rel,
            compartment=_scope(path, default) if kind == "yourcontext" and not ingest else default,
            action=Action.SKIP,
            trust=TrustState.EXTERNAL,
            published=False,
        )
        try:
            raw = (base / path).read_bytes()
        except OSError as exc:
            item.warnings.append(f"{rel}: unable to read ({exc.strerror})")
            yield Step(item)
            continue
        item.size_bytes = len(raw)
        try:
            text = raw.decode("utf-8-sig")
            if "\x00" in text:
                raise ValueError("Binary data")
        except ValueError:
            item.warnings.append(f"{rel}: binary or non-UTF8 file")
            text = None

        if ingest or archive or is_chat or config:
            prefix = "ingested" if ingest else kind
            evidence = f"evidence/{prefix}/{rel}"
            hits = scan_asi06_injection(text or "")
            if config and not ingest and not hits:
                continue
            yield _archive(item, evidence, raw)
            if is_chat and not ingest and text is not None:
                yield from _chats(item, path, text, evidence, hits, warnings)
            elif ingest or hits:
                content = text if text is not None else f"Binary artifact: {evidence}"
                yield _proposal(item, evidence, path.stem, content, hits)
            continue
        if text is None:
            yield Step(item)
            continue

        decision = kind == "git-markdown" and _decision(path)
        item.action = Action.IMPORT_DECISION if decision else Action.IMPORT_PAGE
        item.target_relpath = ("decisions/" if decision else "pages/") + rel
        item.trust = TrustState.MACHINE_CONFIRMED
        meta, body = parse_note(path, text, vault, item.warnings)
        if decision:
            meta.type = "decision"
        yield from _document(item, meta, body, text, f"evidence/{kind}/{rel}", raw)
        if vault and item.action == Action.IMPORT_PAGE:
            imported.add(rel)

    if vault:
        for target in sorted(vault.targets - imported):
            warnings.append(f"Wikilink target skipped or quarantined: {target}")
