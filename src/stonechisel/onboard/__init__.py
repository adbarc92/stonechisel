"""Read-only discovery, sovereign copies and source-gated ingestion."""

from collections import Counter
from hashlib import sha256
from pathlib import Path
from typing import cast

from stonechisel.gardener import GardenerRuntime
from stonechisel.models import (
    Compartment,
    OnboardAction,
    OnboardPlan,
    OnboardResult,
    OnboardSourceKind,
    SpecialistRole,
)

from ._source import Kind, destination, detect_source_kind, prepare_store
from ._steps import Step, steps

__all__ = ["apply_onboard", "detect_source_kind", "ingest_path", "plan_onboard"]


def _kind(source: Path, kind: OnboardSourceKind) -> Kind:
    if kind == OnboardSourceKind.AUTO:
        return detect_source_kind(source)
    return cast(Kind, kind.value)


def plan_onboard(
    source: Path,
    *,
    kind: OnboardSourceKind = OnboardSourceKind.AUTO,
    default_compartment: Compartment | None = None,
) -> OnboardPlan:
    """Preview actions without initializing or writing a store."""
    detected = _kind(source, kind)
    git = detected == "git-markdown"
    plan = OnboardPlan(
        source_root=str(source.resolve()),
        detected_kind=detected,
        recommended_mode="in-place" if git else "sovereign-copy",
        advisory="Use stonechisel init --here for zero-copy mode." if git else "",
    )
    for step in steps(source, detected, default_compartment, plan.warnings):
        item = step.item
        plan.items.append(item)
        if item.action == OnboardAction.SKIP:
            plan.skipped_count += 1
        if item.asi06_signals:
            plan.asi06_quarantined += 1
    plan.compartment_counts = dict(Counter(i.compartment.value for i in plan.items))
    plan.warnings.extend(w for i in plan.items for w in i.warnings)
    plan.warnings = list(dict.fromkeys(plan.warnings))
    return plan


def _write(root: Path, step: Step, result: OnboardResult) -> None:
    item = step.item
    if item.action == OnboardAction.QUARANTINE_PROPOSAL:
        # Use a portable, isolated future target even for non-Markdown inbox files.
        digest = sha256(step.evidence.encode() + b"\0" + step.data).hexdigest()
        proposal = GardenerRuntime(root).propose(
            specialist=SpecialistRole.INGEST,
            target_relpath=f"pages/ingested/{item.compartment.value}/{digest}.md",
            action="create",
            title=step.title,
            content=step.data.decode(),
            evidence_roots=[step.evidence],
        )
        result.quarantined_proposals.append(proposal.proposal_id)
        result.written_files.append(f"proposals/{proposal.proposal_id}.json")
        return

    target = item.target_relpath
    assert target is not None
    path = destination(root, target)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Never truncate an existing file, including a hard link to the original.
    try:
        with path.open("xb") as stream:
            stream.write(step.data)
    except FileExistsError:
        if path.is_file() and path.read_bytes() == step.data:
            return
        raise ValueError(f"Refusing to overwrite existing artifact: {target}") from None
    result.written_files.append(target)


def _run(
    source: Path,
    dest: Path,
    kind: Kind,
    default: Compartment | None,
    dry_run: bool,
    *,
    ingest: bool = False,
) -> OnboardResult:
    result = OnboardResult(
        source_root=str(source.resolve()),
        dest_root=str(dest.resolve()),
        detected_kind=kind,
        dry_run=dry_run,
    )
    root = None if dry_run else prepare_store(source, dest)
    for step in steps(source, kind, default, result.warnings, ingest=ingest):
        result.warnings.extend(step.item.warnings)
        if step.item.action == OnboardAction.SKIP:
            result.skipped_count += 1
        elif root is not None:
            _write(root, step, result)
    if not dry_run and not ingest and root is not None:
        # Seek imports the onboarding source walker during module initialization.
        from stonechisel.gardener import baseline_sources

        result.warnings.extend(baseline_sources(root, [source]).warnings)
    result.warnings = list(dict.fromkeys(result.warnings))
    return result


def apply_onboard(
    source: Path,
    dest: Path,
    *,
    kind: OnboardSourceKind = OnboardSourceKind.AUTO,
    default_compartment: Compartment | None = None,
    dry_run: bool = True,
) -> OnboardResult:
    """Preview or copy an existing source into a disjoint sovereign store."""
    return _run(source, dest, _kind(source, kind), default_compartment, dry_run)


def ingest_path(
    store_root: Path,
    source: Path,
    *,
    compartment: Compartment = Compartment.UNCLASSIFIED,
    dry_run: bool = True,
    quarantine_only: bool = True,
) -> OnboardResult:
    """Archive files and stage proposals. Only Gardener approval can promote them."""
    return _run(source, store_root, detect_source_kind(source), compartment, dry_run, ingest=True)
