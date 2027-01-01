"""Build the same scanned operations for preview and execution."""

import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, unquote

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


_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)")
_MD_LINK = re.compile(
    r"`+[^`\n]+`+|(\[[^\[\]\n]*\]\(\s*)(<[^>]+>|(?:[^\s()]|\([^()]*\))+)"
    r"(\s*(?:\"[^\"]*\"|'[^']*'|\([^()]*\))?\s*\))"
)
_EXTERNAL_URL = re.compile(r"^(?:[a-zA-Z][\w+.-]*:|[/\\#])")


def _rewrite_relocated_links(
    source_rel: str, target_rel: str, body: str, relocation_map: dict[str, str]
) -> str:
    """Preserve relative Markdown links when ADRs move to decisions/ and pages to pages/."""
    src_parent = posixpath.dirname(source_rel)
    dst_parent = posixpath.dirname(target_rel)

    def replace(match: re.Match[str]) -> str:
        if not match[1]:
            return match[0]
        raw_link = match[2]
        unwrapped = raw_link.removeprefix("<").removesuffix(">")
        if _EXTERNAL_URL.match(unwrapped):
            return match[0]
        path_part, sep, suffix = unwrapped.partition("#")
        if not path_part:
            return match[0]
        resolved = posixpath.normpath(posixpath.join(src_parent, unquote(path_part)))
        mapped = relocation_map.get(resolved.casefold())
        if mapped is None:
            return match[0]
        new_rel = quote(posixpath.relpath(mapped, dst_parent))
        if sep:
            new_rel += "#" + suffix
        if raw_link.startswith("<") and raw_link.endswith(">"):
            new_rel = f"<{new_rel}>"
        return f"{match[1]}{new_rel}{match[3]}"

    lines = body.splitlines(keepends=True)
    fence = ""
    for idx, line in enumerate(lines):
        marker = _FENCE.match(line)
        if fence:
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                fence = ""
        elif marker:
            fence = marker[1]
        else:
            lines[idx] = _MD_LINK.sub(replace, line)
    return "".join(lines)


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
    relocation_map: dict[str, str] = {}
    if kind == "git-markdown" and not ingest:
        for p in paths:
            if p.suffix.lower() == ".md":
                rel_p = p.as_posix()
                relocation_map[rel_p.casefold()] = (
                    "decisions/" if _decision(p) else "pages/"
                ) + rel_p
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
        if relocation_map and item.target_relpath is not None:
            body = _rewrite_relocated_links(rel, item.target_relpath, body, relocation_map)
        if decision:
            meta.type = "decision"
        yield from _document(item, meta, body, text, f"evidence/{kind}/{rel}", raw)
        if vault and item.action == Action.IMPORT_PAGE:
            imported.add(rel)

    if vault:
        for target in sorted(vault.targets - imported):
            warnings.append(f"Wikilink target skipped or quarantined: {target}")
