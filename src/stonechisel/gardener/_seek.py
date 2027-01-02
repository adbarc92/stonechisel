"""Incremental, read-only discovery feeding the Gardener quarantine."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from collections.abc import Iterator, Sequence
from hashlib import sha256
from pathlib import Path
from typing import Annotated

from pydantic import Field, TypeAdapter, ValidationError

from stonechisel.audit import run_check, scan_asi06_injection
from stonechisel.clarity import load_query_gaps
from stonechisel.models import (
    CheckFinding,
    Compartment,
    KnowledgeObject,
    ProposalState,
    SeekCandidate,
    SeekCandidateKind,
    SeekReport,
    SourceRevision,
    SpecialistRole,
)
from stonechisel.onboard._source import files, linked
from stonechisel.onboard._steps import _decision
from stonechisel.store import StoreLayout, load_all_objects_resilient, resolve_layout

from . import GardenerRuntime, WriteQuarantineError, _atomic_destination

_STATE = TypeAdapter(dict[str, dict[str, Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]]])
_MARKER = re.compile(r"<!-- seek-fingerprint: ([a-fA-F0-9]{64}) -->")
_TEXT = {".md", ".markdown", ".txt"}


def _digest(*parts: str) -> str:
    return sha256("\0".join(parts).encode()).hexdigest()


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9_-]+", "-", text.casefold()).strip("-_")[:64] or "note"


def _normalized(ref: str) -> str:
    path = ref.strip().replace("\\", "/").casefold().split("#", 1)[0]
    return posixpath.normpath(path).lstrip("/")


def _evidence_key(roots: Sequence[str]) -> frozenset[str]:
    return frozenset(map(_normalized, roots))


def _store_layout(store_root: Path) -> StoreLayout:
    if linked(store_root) or not store_root.is_dir():
        raise ValueError(f"Expected an unlinked store directory: {store_root}")
    return resolve_layout(store_root)


def _validated_sources(store_root: Path, sources: Sequence[Path]) -> tuple[StoreLayout, list[Path]]:
    layout = _store_layout(store_root)
    origins = []
    for src in sources:
        if linked(src) or not (src.is_file() or src.is_dir()):
            raise ValueError(f"Expected an unlinked file or directory: {src}")
        origin = src.resolve()
        if layout.root.is_relative_to(origin) or origin.is_relative_to(layout.root):
            raise ValueError("Source and store must be disjoint")
        origins.append(origin)
    return layout, origins


def _state_path(layout: StoreLayout) -> Path:
    relative = (layout.local_dir / "seek-state.json").relative_to(layout.root)
    return GardenerRuntime(layout.root)._checked_path(relative.as_posix())


def _read_state(layout: StoreLayout) -> dict[str, dict[str, str]]:
    try:
        return _STATE.validate_json(_state_path(layout).read_bytes())
    except (FileNotFoundError, ValidationError):
        return {}


def _write_state(layout: StoreLayout, state: dict[str, dict[str, str]]) -> None:
    with _atomic_destination(_state_path(layout)) as temp:
        temp.write_bytes(_STATE.dump_json(state, indent=2))


def advance_seek_cursor(store_root: Path, *, source_revisions: Sequence[SourceRevision]) -> None:
    """Merge acknowledged snapshots without reading newer edits from the source."""
    if not source_revisions:
        return
    layout = _store_layout(store_root)
    state = _read_state(layout)
    for revision in source_revisions:
        state.setdefault(revision.origin, {})[revision.relpath] = revision.sha256
    _write_state(layout, state)


def _notes(source: Path, warnings: list[str]) -> Iterator[tuple[Path, bytes, str]]:
    base = source if source.is_dir() else source.parent
    for rel in files(source, warnings):
        if rel.suffix.lower() not in _TEXT:
            continue
        try:
            raw = (base / rel).read_bytes()
            text = raw.decode("utf-8-sig")
            if "\x00" in text:
                raise ValueError
        except (OSError, ValueError):
            warnings.append(f"Skipped unreadable or binary file: {rel}")
            continue
        yield rel, raw, text


def baseline_sources(store_root: Path, sources: Sequence[Path]) -> SeekReport:
    """Record current note revisions without archiving evidence or staging proposals."""
    layout, origins = _validated_sources(store_root, sources)
    state = _read_state(layout)
    warnings: list[str] = []
    for origin in origins:
        revisions = state.setdefault(origin.as_posix(), {})
        for rel, raw, _ in _notes(origin, warnings):
            revisions[rel.as_posix()] = sha256(raw).hexdigest()
    _write_state(layout, state)
    return SeekReport(
        store_root=str(layout.root),
        sources_scanned=list(map(str, origins)),
        dry_run=False,
        source_mutated=False,
        warnings=warnings,
    )


def _target(gardener: GardenerRuntime, slug: str, rel: Path) -> tuple[str, bool]:
    md = rel.with_suffix(".md").as_posix()
    page, decision = f"pages/{md}", f"decisions/{md}"
    try:
        if gardener._target(page).is_file():
            return page, True
        if gardener._target(decision).is_file():
            return decision, True
        target = decision if _decision(rel) else f"pages/seek/{slug}/{md}"
        return target, gardener._target(target).is_file()
    except WriteQuarantineError:
        # Even filenames valid on the source filesystem can be invalid OKF targets.
        safe = f"{_digest(rel.as_posix())[:12]}-{_slug(rel.stem)}.md"
        target = f"pages/seek/{slug}/{safe}"
        return target, gardener._target(target).is_file()


class _Run:
    """Share proposal identities, evidence citations and one cap across all seekers."""

    def __init__(
        self,
        root: Path,
        report: SeekReport,
        compartment: Compartment,
        max_proposals: int,
        enforce_budget: bool,
        validate: bool,
    ) -> None:
        self.gardener = GardenerRuntime(root)
        self.report = report
        self.compartment = compartment
        self.max_proposals = max_proposals
        self.enforce_budget = enforce_budget
        self.validate = validate
        self.fingerprints: set[str] = set()
        self.unmarked: set[tuple[str, str, frozenset[str]]] = set()
        self.cited: set[str] = set()
        for prop in self.gardener.list_proposals():
            roots = _evidence_key(prop.evidence_roots)
            self.cited.update(roots)
            if marker := _MARKER.match(prop.content):
                self.fingerprints.add(marker[1].lower())
            elif prop.state != ProposalState.REJECTED:
                self.unmarked.add((prop.target_relpath, prop.action, roots))

    def stage(self, cand: SeekCandidate, body: str, archive: bytes | None = None) -> bool:
        """Return whether an external source revision can advance its cursor."""
        report = self.report
        report.candidates.append(cand)
        target = cand.target_relpath
        roots = _evidence_key(cand.evidence_roots)
        # Marked proposals are revision-specific. A new revision can have the
        # exact same target, action and evidence location as its predecessor.
        if cand.fingerprint in self.fingerprints or (target, cand.action, roots) in self.unmarked:
            cand.skipped_reason = "duplicate_proposal"
            report.skipped_duplicates += 1
            return not report.dry_run
        if report.dry_run or target is None:
            return False
        if self.enforce_budget and not self.gardener.has_budget(cand.specialist):
            cand.skipped_reason = "budget_exceeded"
            report.budget_blocked += 1
            return False
        if len(report.staged_proposals) >= self.max_proposals:
            cand.skipped_reason = "max_proposals_reached"
            return False

        if archive is not None:
            path = self.gardener._checked_path(cand.evidence_roots[0])
            with _atomic_destination(path) as temp:
                temp.write_bytes(archive)
        prop = self.gardener.propose(
            specialist=cand.specialist,
            target_relpath=target,
            action=cand.action,
            title=cand.title,
            content=f"<!-- seek-fingerprint: {cand.fingerprint} -->\n\n{body}",
            evidence_roots=cand.evidence_roots,
            compartment=self.compartment,
        )
        self.fingerprints.add(cand.fingerprint)
        cand.proposal_id = pid = prop.proposal_id
        report.staged_proposals.append(pid)
        if self.validate:
            if self.gardener.validate_proposal(pid).state == ProposalState.VALIDATED:
                report.validated_proposals.append(pid)
            else:
                report.rejected_proposals.append(pid)
        return True


def _sources(run: _Run, origins: Sequence[Path], layout: StoreLayout) -> None:
    report = run.report
    try:
        state = _read_state(layout)
    except WriteQuarantineError:
        report.warnings.append("Ignoring unsafe seek state path")
        state = {}
        writable = False
    else:
        writable = True

    changed = False
    for source in origins:
        key = source.as_posix()
        slug = f"{_slug(source.name)}-{_digest(key)[:12]}"
        revisions = state.setdefault(key, {})
        for rel, raw, text in _notes(source, report.warnings):
            name = rel.as_posix()
            digest = sha256(raw).hexdigest()
            prior = revisions.get(name)
            evidence = f"evidence/seek/{slug}/{name}"
            run.cited.add(_normalized(evidence))
            if prior == digest:
                continue
            target, exists = _target(run.gardener, slug, rel)
            kind: SeekCandidateKind = "source-modified" if prior else "source-new"
            # A discarded cache must not resurrect a previously staged modification.
            if not prior and _digest("source-modified", target, digest) in run.fingerprints:
                kind = "source-modified"
            modified = kind == "source-modified"
            cand = SeekCandidate(
                kind=kind,
                specialist=SpecialistRole.GROW if modified else SpecialistRole.HARVEST,
                action="update" if modified or exists else "create",
                source_ref=str(source / rel if source.is_dir() else source),
                source_revision=SourceRevision(origin=key, relpath=name, sha256=digest),
                target_relpath=target,
                title=_title(rel, text),
                summary=f"{'Modified' if modified else 'New'} source: {name}",
                fingerprint=_digest(kind, target, digest),
                evidence_roots=[evidence],
                asi06_signals=scan_asi06_injection(text),
            )
            if run.stage(cand, text, raw):
                revisions[name] = digest
                changed = True
    if changed and writable:
        _write_state(layout, state)


def _title(rel: Path, text: str) -> str:
    heading = re.search(r"^#[ \t]+(.+)$", text, re.MULTILINE)
    return heading[1].strip() if heading else rel.stem


def _evidence(run: _Run, objects: Sequence[KnowledgeObject]) -> None:
    directory = run.gardener.root / "evidence"
    if linked(directory) or not directory.is_dir():
        return
    active = {_normalized(ref) for obj in objects for ref in obj.metadata.sources}
    for rel, raw, text in _notes(directory, run.report.warnings):
        ref = f"evidence/{rel.as_posix()}"
        key = _normalized(ref)
        if key in active:
            continue
        if key in run.cited:
            if not run.report.dry_run and not key.startswith("evidence/seek/"):
                run.report.skipped_duplicates += 1
            continue
        digest = sha256(raw).hexdigest()
        target = f"pages/harvested/{digest[:12]}-{_slug(rel.stem)}.md"
        cand = SeekCandidate(
            kind="unreferenced-evidence",
            specialist=SpecialistRole.HARVEST,
            action="create",
            source_ref=ref,
            target_relpath=target,
            title=_title(rel, text),
            summary=f"Uncited evidence: {ref}",
            fingerprint=_digest("unreferenced-evidence", target, ref, digest),
            evidence_roots=[ref],
            asi06_signals=scan_asi06_injection(text),
        )
        run.stage(cand, text)


def _hygiene(run: _Run, objects: Sequence[KnowledgeObject], today: str | None) -> None:
    root = run.gardener.root
    active = {obj.relpath: obj for obj in objects}
    groups: dict[tuple[str, SeekCandidateKind], list[CheckFinding]] = defaultdict(list)
    kinds: dict[str, SeekCandidateKind] = {
        "stale-doc": "stale-doc",
        "code-drift": "code-drift",
        "dead-path": "broken-ref",
        "broken-link": "broken-ref",
    }
    for finding in run_check(root, today=today).findings:
        file = finding.file
        if file in active and file.startswith(("pages/", "decisions/")) and finding.kind in kinds:
            groups[file, kinds[finding.kind]].append(finding)

    for (file, kind), findings in groups.items():
        try:
            path = run.gardener._target(file)
        except WriteQuarantineError as exc:
            run.report.warnings.append(str(exc))
            continue
        obj = active[file]
        stale = kind == "stale-doc"
        refs = obj.metadata.sources if stale else [f.ref for f in findings]
        roots = list(
            dict.fromkeys(
                ref
                for ref in refs
                if ref.strip()
                and _normalized(ref) != file.casefold()
                and "proposals" not in ref.replace("\\", "/").casefold().split("/")
            )
        )
        snapshot = None
        if not roots:
            if run.report.dry_run:
                roots = ["evidence/check-report"]
            else:
                snapshot = path.read_bytes()
                roots = [f"evidence/seek/hygiene/{obj.revision_sha256[:12]}.md"]
                run.cited.update(roots)
        summary = "\n".join(dict.fromkeys(f.message for f in findings))
        cand = SeekCandidate(
            kind=kind,
            specialist=SpecialistRole.PRUNE if stale else SpecialistRole.CHALLENGE,
            action="deprecate" if stale else "dispute",
            source_ref=file,
            target_relpath=file,
            title=obj.metadata.title,
            summary=summary,
            fingerprint=_digest(kind, file, obj.revision_sha256, summary),
            evidence_roots=roots,
        )
        run.stage(cand, obj.body, snapshot)


def seek_context(
    store_root: Path,
    *,
    sources: Sequence[Path] = (),
    compartment: Compartment = Compartment.WORK,
    include_hygiene: bool = True,
    include_evidence: bool = True,
    include_gaps: bool = True,
    max_proposals: int = 20,
    enforce_budget: bool = False,
    dry_run: bool = True,
    validate: bool = False,
    today: str | None = None,
) -> SeekReport:
    """Preview or quarantine new evidence and maintenance work. Never approve edits."""
    layout, origins = _validated_sources(store_root, sources)
    root = layout.root

    report = SeekReport(
        store_root=str(root), dry_run=dry_run, sources_scanned=list(map(str, origins))
    )
    run = _Run(root, report, compartment, max_proposals, enforce_budget, validate)
    if origins:
        _sources(run, origins, layout)
    if include_hygiene or include_evidence:
        objects, errors = load_all_objects_resilient(root)
        report.warnings.extend(f"{file}: {error}" for file, error in errors)
        if include_hygiene:
            _hygiene(run, objects, today)
        if include_evidence:
            _evidence(run, objects)
    if include_gaps:
        for gap in load_query_gaps(root):
            run.stage(
                SeekCandidate(
                    kind="query-gap",
                    specialist=SpecialistRole.GROW,
                    action="create",
                    source_ref=gap.query,
                    title=f"Query gap: {gap.query}",
                    summary=f"Unanswered {gap.miss_count}x in domain {gap.domain}",
                    fingerprint=_digest("query-gap", gap.domain, gap.query.casefold()),
                    skipped_reason="advisory_only",
                ),
                "",
            )
    return report
