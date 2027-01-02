"""Stone Chisel CLI — sharp, complete surface for sovereign context and verified Common Context."""

from __future__ import annotations

import json
import shlex
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Literal, cast

import typer
import yaml
from pydantic import TypeAdapter

from stonechisel import __version__
from stonechisel.audit import run_check
from stonechisel.clarity import ProgressiveClarityEngine
from stonechisel.commons import (
    CommonsError,
    compose_and_mount_packs,
    fork_pack,
    generate_publisher_keypair,
    load_publisher_keypair,
    publish_pack,
    save_publisher_keypair,
    stage_pack,
    verify_pack_offline,
)
from stonechisel.gardener import (
    CURATOR_PRESETS,
    GardenerRuntime,
    SpecialistBudgetExceededError,
    WriteQuarantineError,
    _atomic_destination,
    apply_curate_batch,
    baseline_sources,
    build_curate_packet,
    load_curator_config,
    run_curator_command,
    save_curator_config,
    seek_context,
    summarize_utility,
)
from stonechisel.gardener._curate import parse_curate_batch
from stonechisel.mcp import run_mcp_stdio
from stonechisel.models import (
    CalibrationTrial,
    Compartment,
    CurateApplyReport,
    CuratePacket,
    CuratorConfig,
    CuratorProvider,
    OKFMetadata,
    OnboardSourceKind,
    Proposal,
    ProposalDecisionBatch,
    ProposalDecisionReport,
    ProposalDecisionResult,
    ProposalState,
    QidAttribute,
    SpecialistRole,
    TrustState,
)
from stonechisel.onboard import apply_onboard, ingest_path, plan_onboard
from stonechisel.status import collect_store_status
from stonechisel.store import (
    CANONICAL_DIRS,
    init_store,
    resolve_layout,
    write_okf_document,
)
from stonechisel.ui import workbench_metadata, write_workbench_html

app = typer.Typer(
    name="stonechisel",
    help=(
        "Carve living truth out of noise: sovereign OKF context store, quarantined gardeners, "
        "Progressive Clarity MCP, read-only existing-store onboarding, and verified Common Context."
    ),
    no_args_is_help=True,
    add_completion=False,
)
keys_app = typer.Typer(help="Manage Ed25519 publisher keypairs.")
app.add_typer(keys_app, name="keys")
proposals_app = typer.Typer(help="Inspect Gardener proposals and apply review decisions.")
app.add_typer(proposals_app, name="proposals")
curate_app = typer.Typer(
    help="Context-enriched overnight curator packet, apply, run, config, and utility."
)
app.add_typer(curate_app, name="curate")

_TRIALS_ADAPTER = TypeAdapter(list[CalibrationTrial])
_QID_CATEGORIES: frozenset[str] = frozenset(
    {
        "role",
        "region",
        "tenure",
        "stack",
        "organization",
        "employer",
        "date_narrow",
        "rare_identifier",
        "email_or_handle",
        "path_leak",
    }
)


def _parse_qid_specs(specs: list[str]) -> list[QidAttribute]:
    attrs: list[QidAttribute] = []
    for raw in specs:
        if "=" not in raw:
            raise typer.BadParameter(f"Expected category=value[:weight], got {raw!r}")
        cat, rest = raw.split("=", 1)
        cat = cat.strip().lower()
        if cat not in _QID_CATEGORIES:
            raise typer.BadParameter(f"Unknown QID category {cat!r}")
        weight = 1.0
        val = rest
        if ":" in rest:
            candidate_val, candidate_w = rest.rsplit(":", 1)
            try:
                weight = float(candidate_w)
                val = candidate_val
            except ValueError:
                val = rest
        attrs.append(
            QidAttribute(
                category=cast(
                    Literal[
                        "role",
                        "region",
                        "tenure",
                        "stack",
                        "organization",
                        "employer",
                        "date_narrow",
                        "rare_identifier",
                        "email_or_handle",
                        "path_leak",
                    ],
                    cat,
                ),
                value=val.strip(),
                weight=weight,
            )
        )
    return attrs


def _load_trials(trials_file: Path | None) -> list[CalibrationTrial]:
    if trials_file is None:
        return []
    return _TRIALS_ADAPTER.validate_json(trials_file.read_bytes())


@app.command()
def version() -> None:
    """Print the Stone Chisel version."""
    typer.echo(f"stonechisel {__version__}")


@app.command()
def init(
    path: Annotated[Path, typer.Argument(help="Target directory to initialize.")] = Path("."),
    here: Annotated[
        bool,
        typer.Option("--here", help="Zero-migration Day-1 in-place mode on an existing repo."),
    ] = False,
) -> None:
    """Initialize a Stone Chisel sovereign store or zero-migration in-place repository."""
    layout = init_store(path, in_place=here)
    mode = "in-place" if layout.in_place else "sovereign"
    typer.echo(f"Initialized Stone Chisel ({mode}) at {layout.root}")


@app.command()
def onboard(
    source: Annotated[
        Path,
        typer.Argument(help="Existing store/vault/repo/export to inspect read-only."),
    ],
    dest: Annotated[
        Path | None,
        typer.Option("--dest", help="Disjoint destination directory for a new Stone Chisel store."),
    ] = None,
    source_format: Annotated[
        OnboardSourceKind,
        typer.Option("--format", help="Source adapter (auto, yourcontext, obsidian, ...)."),
    ] = OnboardSourceKind.AUTO,
    compartment: Annotated[
        Compartment | None,
        typer.Option("--compartment", help="Override default compartment for imported notes."),
    ] = None,
    apply: Annotated[
        bool,
        typer.Option("--apply", help="Write into --dest (default is strictly read-only dry-run)."),
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Emit structured JSON output.")] = False,
) -> None:
    """Inspect and safely onboard an existing context store without ever mutating the source."""
    try:
        if not apply:
            plan = plan_onboard(source, kind=source_format, default_compartment=compartment)
            if as_json:
                typer.echo(plan.model_dump_json(indent=2))
            else:
                typer.echo(
                    f"Dry-run onboard plan ({plan.detected_kind}, "
                    f"recommended={plan.recommended_mode}, source_mutated=False):"
                )
                typer.echo(
                    f"  items={len(plan.items)} quarantined={plan.asi06_quarantined} "
                    f"skipped={plan.skipped_count} compartments={plan.compartment_counts}"
                )
                if plan.advisory:
                    typer.echo(f"  advisory: {plan.advisory}")
                for warning in plan.warnings[:20]:
                    typer.echo(f"  warning: {warning}")
            return

        if dest is None:
            raise typer.BadParameter("--dest is required when --apply is set")
        result = apply_onboard(
            source,
            dest,
            kind=source_format,
            default_compartment=compartment,
            dry_run=False,
        )
    except ValueError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from None

    if as_json:
        typer.echo(result.model_dump_json(indent=2))
    else:
        typer.echo(
            f"Onboarded ({result.detected_kind}) into {result.dest_root} "
            f"[written={len(result.written_files)}, "
            f"quarantined={len(result.quarantined_proposals)}, "
            f"source_mutated={result.source_mutated}]"
        )


@app.command()
def ingest(
    source: Annotated[Path, typer.Argument(help="File or folder to ingest read-only.")],
    store: Annotated[Path, typer.Option("--store", help="Target Stone Chisel store root.")] = Path(
        "."
    ),
    compartment: Annotated[
        Compartment,
        typer.Option("--compartment", help="Compartment assigned to ingested items."),
    ] = Compartment.UNCLASSIFIED,
    apply: Annotated[
        bool,
        typer.Option(
            "--apply", help="Archive to evidence/ and stage proposals/ (default dry-run)."
        ),
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Emit structured JSON output.")] = False,
) -> None:
    """Source-gated ingestion into evidence/ + quarantined proposals/ (never mutates source)."""
    try:
        result = ingest_path(store, source, compartment=compartment, dry_run=not apply)
    except ValueError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from None
    if as_json:
        typer.echo(result.model_dump_json(indent=2))
    else:
        mode = "APPLIED" if apply else "DRY-RUN"
        typer.echo(
            f"ingest [{mode}] source={result.source_root} -> {result.dest_root} "
            f"(written={len(result.written_files)}, "
            f"quarantined={len(result.quarantined_proposals)}, "
            f"source_mutated={result.source_mutated})"
        )


@app.command()
def check(
    path: Annotated[Path, typer.Argument(help="Store or repository root to check.")] = Path("."),
    today: Annotated[
        str | None, typer.Option("--today", help="Override ISO YYYY-MM-DD date.")
    ] = None,
    strict: Annotated[
        bool, typer.Option("--strict", help="Exit 1 when any finding is reported.")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Emit structured JSON report.")] = False,
) -> None:
    """Run deterministic $0 CI: staleness, dead paths, broken links, code drift, ASI06 gate."""
    report = run_check(path, today=today)
    if as_json:
        typer.echo(report.model_dump_json(indent=2))
    else:
        status_str = "OK" if report.ok else f"FAIL ({len(report.findings)} findings)"
        typer.echo(f"stonechisel check ({report.docs_checked} docs): {status_str}")
        for f in report.findings:
            typer.echo(f"  [{f.kind}] {f.file}:{f.line} — {f.message}")
    if strict and not report.ok:
        raise typer.Exit(code=1)


@app.command()
def status(
    path: Annotated[Path, typer.Argument(help="Store or repository root.")] = Path("."),
    as_json: Annotated[bool, typer.Option("--json", help="Emit structured JSON report.")] = False,
) -> None:
    """Show read-only store health, compartments, proposals, mounted packs, QID ledger, and Lean."""
    rep = collect_store_status(path)
    if as_json:
        typer.echo(rep.model_dump_json(indent=2))
    else:
        mode = "in-place" if rep.in_place else "sovereign"
        typer.echo(f"Stone Chisel ({mode}) at {rep.root}")
        typer.echo(f"  docs={rep.total_docs} compartments={rep.compartment_counts}")
        typer.echo(
            f"  proposals_pending={rep.pending_proposals} mounted_packs={len(rep.mounted_packs)}"
        )
        typer.echo(
            f"  qid_ledger_ok={rep.qid_ledger_ok} entries={rep.qid_ledger_entries} "
            f"cumulative_score={rep.qid_ledger_score:.2f}/{rep.qid_threshold:.2f}"
        )
        typer.echo(f"  turn0_broadcast={rep.turn0_broadcast} lean_pcc={rep.lean_pcc_available}")


@app.command()
def route(
    query: Annotated[str, typer.Argument(help="Topic or question to orient on.")],
    store: Annotated[Path, typer.Option("--store", help="Store or repo root.")] = Path("."),
    domain: Annotated[str, typer.Option("--domain", help="Isolated visibility domain.")] = "work",
    scope: Annotated[str | None, typer.Option("--scope", help="Mandatory invariant scope.")] = None,
    max_bytes: Annotated[int, typer.Option("--max-bytes", help="Strict JSON byte cap.")] = 8192,
    record_gaps: Annotated[bool, typer.Option("--record-gaps", help="Log misses locally.")] = False,
) -> None:
    """Progressive Clarity L0 topic map + L1 opaque handles with out-of-band invariants."""
    engine = ProgressiveClarityEngine(store, domain=domain, record_gaps=record_gaps)
    try:
        res = engine.route(query, scope=scope, max_bytes=max_bytes)
    finally:
        engine.close()
    typer.echo(res.model_dump_json(indent=2))
    if res.error:
        raise typer.Exit(code=1)


@app.command()
def pull(
    handles: Annotated[list[str], typer.Argument(help="Opaque UNIT-* handles to resolve.")],
    store: Annotated[Path, typer.Option("--store", help="Store or repo root.")] = Path("."),
    domain: Annotated[str, typer.Option("--domain", help="Isolated visibility domain.")] = "work",
    depth: Annotated[
        Literal["slice", "full"], typer.Option("--depth", help="L2 slice or L3 full doc.")
    ] = "slice",
    scope: Annotated[str | None, typer.Option("--scope", help="Mandatory invariant scope.")] = None,
    max_bytes: Annotated[int, typer.Option("--max-bytes", help="Strict JSON byte cap.")] = 5000,
) -> None:
    """Progressive Clarity L2 surgical slice or L3 full document resolution."""
    engine = ProgressiveClarityEngine(store, domain=domain)
    try:
        res = engine.pull(handles, depth=depth, scope=scope, max_bytes=max_bytes)
    finally:
        engine.close()
    typer.echo(res.model_dump_json(indent=2))
    if res.error:
        raise typer.Exit(code=1)


@app.command()
def seek(
    store: Annotated[Path, typer.Option("--store", help="Store root.")] = Path("."),
    source: Annotated[
        list[Path] | None, typer.Option("--source", help="Read-only file or directory. Repeatable.")
    ] = None,
    compartment: Annotated[
        Compartment, typer.Option("--compartment", help="Domain for new documents.")
    ] = Compartment.WORK,
    hygiene: Annotated[bool, typer.Option("--hygiene/--no-hygiene")] = True,
    evidence: Annotated[bool, typer.Option("--evidence/--no-evidence")] = True,
    gaps: Annotated[bool, typer.Option("--gaps/--no-gaps")] = True,
    max_proposals: Annotated[int, typer.Option("--max-proposals", min=0)] = 20,
    enforce_budget: Annotated[bool, typer.Option("--enforce-budget")] = False,
    apply: Annotated[bool, typer.Option("--apply", help="Stage proposals for review.")] = False,
    baseline: Annotated[
        bool, typer.Option("--baseline", help="Record current sources without staging proposals.")
    ] = False,
    validate: Annotated[bool, typer.Option("--validate", help="Check staged proposals.")] = False,
    today: Annotated[str | None, typer.Option("--today", help="Check date (YYYY-MM-DD).")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Discover changed sources, uncited evidence, document issues and query gaps."""
    try:
        if baseline:
            if apply:
                raise ValueError("--baseline cannot be combined with --apply")
            if not source:
                raise ValueError("--baseline requires --source")
            report = baseline_sources(store, source)
        else:
            report = seek_context(
                store,
                sources=source or [],
                compartment=compartment,
                include_hygiene=hygiene,
                include_evidence=evidence,
                include_gaps=gaps,
                max_proposals=max_proposals,
                enforce_budget=enforce_budget,
                dry_run=not apply,
                validate=validate,
                today=today,
            )
    except (ValueError, WriteQuarantineError, OSError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from None
    if as_json:
        typer.echo(report.model_dump_json(indent=2))
        return
    mode = "Baselined" if baseline else "Applied" if apply else "Dry run"
    typer.echo(
        f"{mode}  candidates={len(report.candidates)} "
        f"staged={len(report.staged_proposals)} validated={len(report.validated_proposals)} "
        f"rejected={len(report.rejected_proposals)} duplicates={report.skipped_duplicates} "
        f"budget_blocked={report.budget_blocked}"
    )
    for cand in report.candidates:
        status = cand.skipped_reason or cand.proposal_id or ""
        typer.echo(f"  {cand.kind}  {cand.target_relpath or cand.title}  {status}".rstrip())
        typer.echo(f"    {cand.summary}")
    for warning in report.warnings:
        typer.echo(f"Warning: {warning}", err=True)


@app.command()
def tend(
    target_relpath: Annotated[str, typer.Argument(help="Target pages/ or decisions/ path.")],
    title: Annotated[str, typer.Option("--title", help="Proposal title.")],
    content: Annotated[str, typer.Option("--content", help="Proposed Markdown body.")],
    evidence: Annotated[
        list[str], typer.Option("--evidence", help="Transitive provenance evidence root.")
    ],
    action: Annotated[
        Literal["create", "update", "deprecate", "dispute", "harvest"],
        typer.Option("--action", help="Gardener proposal action."),
    ] = "update",
    specialist: Annotated[
        SpecialistRole, typer.Option("--specialist", help="Gardener specialist role.")
    ] = SpecialistRole.GROW,
    store: Annotated[Path, typer.Option("--store", help="Store root.")] = Path("."),
    validate: Annotated[
        bool, typer.Option("--validate/--no-validate", help="Run deterministic quarantine gate.")
    ] = True,
) -> None:
    """Stage a quarantined Gardener proposal under proposals/ (never edits approved docs)."""
    gardener = GardenerRuntime(store)
    try:
        prop = gardener.propose(
            specialist=specialist,
            target_relpath=target_relpath,
            action=action,
            title=title,
            content=content,
            evidence_roots=evidence,
        )
        if validate:
            prop = gardener.validate_proposal(prop.proposal_id)
    except (WriteQuarantineError, SpecialistBudgetExceededError, ValueError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from None
    typer.echo(prop.model_dump_json(indent=2))
    if prop.state == ProposalState.REJECTED:
        raise typer.Exit(code=1)


@contextmanager
def _proposal_errors() -> Iterator[None]:
    try:
        yield
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from None


@app.command()
def ui(
    store: Annotated[Path, typer.Option("--store")] = Path("."),
    source: Annotated[list[Path] | None, typer.Option("--source")] = None,
    domain: Annotated[str, typer.Option("--domain")] = "work",
    out: Annotated[Path | None, typer.Option("--out")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Write a self-contained offline review workbench."""
    with _proposal_errors():
        dest = out or resolve_layout(store).local_dir / "workbench.html"
        path = write_workbench_html(store, dest, sources=source, domain=domain)
        if as_json:
            typer.echo(json.dumps(workbench_metadata(path)))
        else:
            typer.echo(f"Wrote offline workbench to {path}")


def _proposal_summary(prop: Proposal) -> str:
    line = (
        f"{prop.proposal_id} {prop.state} {prop.specialist} {prop.action} "
        f"{prop.target_relpath} — {prop.title}"
    )
    if prop.rejection_reason:
        line += f" ({prop.rejection_reason})"
    return " ".join(line.splitlines())


def _print_proposals(items: list[Proposal], *, as_json: bool) -> None:
    if as_json:
        typer.echo(json.dumps([p.model_dump(mode="json") for p in items], indent=2))
    elif not items:
        typer.echo("No proposals found.")
    else:
        for prop in items:
            typer.echo(_proposal_summary(prop))


@proposals_app.command("list")
def proposals_list(
    store: Annotated[Path, typer.Option("--store", help="Store root.")] = Path("."),
    state: Annotated[ProposalState | None, typer.Option("--state", help="Filter by state.")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Emit a JSON array.")] = False,
) -> None:
    """List proposals in creation order."""
    with _proposal_errors():
        items = GardenerRuntime(store).list_proposals(state=state)
    _print_proposals(items, as_json=as_json)


@proposals_app.command("show")
def proposals_show(
    proposal_id: str,
    store: Annotated[Path, typer.Option("--store", help="Store root.")] = Path("."),
    as_json: Annotated[bool, typer.Option("--json", help="Emit the proposal as JSON.")] = False,
) -> None:
    """Inspect the proposed Markdown, provenance, and trust change."""
    with _proposal_errors():
        prop = GardenerRuntime(store).get_proposal(proposal_id)
    if as_json:
        typer.echo(prop.model_dump_json(indent=2))
        return
    typer.echo(f"ID: {prop.proposal_id}")
    typer.echo(f"State: {prop.state}")
    typer.echo(f"Specialist: {prop.specialist}")
    typer.echo(f"Action: {prop.action}")
    typer.echo(f"Target: {prop.target_relpath}")
    typer.echo(f"Trust: {prop.prior_trust or 'none'} -> {prop.resulting_trust}")
    typer.echo(f"Evidence roots: {', '.join(prop.evidence_roots) or 'none'}")
    if prop.rejection_reason:
        typer.echo(f"Rejection reason: {prop.rejection_reason}")
    typer.echo(f"Title: {prop.title}\n")
    typer.echo(prop.content)


@proposals_app.command("validate")
def proposals_validate(
    proposal_id: Annotated[str | None, typer.Argument(help="Proposal ID to validate.")] = None,
    validate_all: Annotated[bool, typer.Option("--all", help="Validate all quarantined.")] = False,
    store: Annotated[Path, typer.Option("--store", help="Store root.")] = Path("."),
    as_json: Annotated[bool, typer.Option("--json", help="Emit JSON results.")] = False,
) -> None:
    """Run the quarantine checks on one proposal or all pending proposals."""
    if (proposal_id is not None) == validate_all:
        typer.echo("Error: Provide either a proposal ID or --all, but not both.", err=True)
        raise typer.Exit(code=1)

    gardener = GardenerRuntime(store)
    if proposal_id is not None:
        with _proposal_errors():
            prop = gardener.validate_proposal(proposal_id)
        typer.echo(prop.model_dump_json(indent=2) if as_json else _proposal_summary(prop))
        if prop.state == ProposalState.REJECTED:
            raise typer.Exit(code=1)
        return

    with _proposal_errors():
        pending = gardener.list_proposals(state=ProposalState.QUARANTINED)
        results = [gardener.validate_proposal(p.proposal_id) for p in pending]
    _print_proposals(results, as_json=as_json)
    if not as_json:
        counts = Counter(p.state for p in results)
        typer.echo(
            f"Validated: {counts[ProposalState.VALIDATED]}  "
            f"Rejected: {counts[ProposalState.REJECTED]}"
        )


@proposals_app.command("reject")
def proposals_reject(
    proposal_id: str,
    reason: Annotated[str, typer.Option("--reason", help="Reviewer feedback.")] = (
        "Rejected by reviewer"
    ),
    store: Annotated[Path, typer.Option("--store", help="Store root.")] = Path("."),
    record_utility: Annotated[bool, typer.Option("--record-utility/--no-record-utility")] = True,
    as_json: Annotated[bool, typer.Option("--json", help="Emit the proposal as JSON.")] = False,
) -> None:
    """Record a reviewer's rejection without changing the target document."""
    with _proposal_errors():
        prop = GardenerRuntime(store).reject_proposal(
            proposal_id, reason=reason, record_utility=record_utility
        )
    typer.echo(prop.model_dump_json(indent=2) if as_json else _proposal_summary(prop))


@app.command()
def approve(
    proposal_id: Annotated[str, typer.Argument(help="Validated 32-hex proposal ID to promote.")],
    store: Annotated[Path, typer.Option("--store", help="Store root.")] = Path("."),
    approver: Annotated[
        str, typer.Option("--approver", help="Human approver identity.")
    ] = "human:owner",
    record_utility: Annotated[bool, typer.Option("--record-utility/--no-record-utility")] = True,
) -> None:
    """Explicitly promote a validated Gardener proposal (trust automatically downgraded)."""
    with _proposal_errors():
        prop = GardenerRuntime(store).approve_proposal(
            proposal_id, approver=approver, record_utility=record_utility
        )
    typer.echo(prop.model_dump_json(indent=2))


@proposals_app.command("apply-decisions")
def proposals_apply_decisions(
    decisions_file: Annotated[Path, typer.Argument(help="Review JSON file or - for stdin.")],
    store: Annotated[Path, typer.Option("--store")] = Path("."),
    approver: Annotated[str, typer.Option("--approver")] = "human:owner",
    record_utility: Annotated[bool, typer.Option("--record-utility/--no-record-utility")] = True,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Apply reviewer decisions in order and report each outcome independently."""
    with _proposal_errors():
        raw = json.loads(
            sys.stdin.read() if decisions_file == Path("-") else decisions_file.read_bytes()
        )
        batch = ProposalDecisionBatch.model_validate(
            {"decisions": raw} if isinstance(raw, list) else raw
        )
        gardener = GardenerRuntime(store)
        report = ProposalDecisionReport(store_root=str(gardener.root))
        for item in batch.decisions:
            pid = item.proposal_id
            result = ProposalDecisionResult(proposal_id=pid, decision=item.decision, ok=False)
            try:
                if item.decision == "validate":
                    prop = gardener.validate_proposal(pid)
                    result.ok = prop.state == ProposalState.VALIDATED
                    if not result.ok:
                        result.error = prop.rejection_reason or f"Cannot validate {prop.state}"
                elif item.decision == "approve":
                    prop = gardener.approve_proposal(
                        pid, approver=approver, record_utility=record_utility
                    )
                    result.ok = True
                else:
                    prop = gardener.reject_proposal(
                        pid,
                        reason=item.reason or "Rejected by reviewer",
                        record_utility=record_utility,
                    )
                    result.ok = True
                result.state = prop.state.value
            except (WriteQuarantineError, ValueError, FileNotFoundError, yaml.YAMLError) as exc:
                result.error = str(exc)
            report.results.append(result)
        report.applied = sum(r.ok for r in report.results)
        report.failed = len(report.results) - report.applied
    if as_json:
        typer.echo(report.model_dump_json(indent=2))
    else:
        for result in report.results:
            typer.echo(f"{result.proposal_id} {result.decision}  {result.error or result.state}")
        typer.echo(f"Applied={report.applied} failed={report.failed}")


def _curator_options(
    store: Path,
    *,
    provider: CuratorProvider | None = None,
    model: str | None = None,
    cmd: str | None = None,
    source: list[Path] | None = None,
    **overrides: bool | int | str | None,
) -> CuratorConfig:
    values = load_curator_config(store).model_dump()
    if provider is not None:
        if provider != values["provider"]:
            values["model"] = CURATOR_PRESETS[provider]["default_model"]
            values["command"] = []
        values["provider"] = provider
    if model is not None:
        values["model"] = model
    if cmd is not None:
        lexer = shlex.shlex(cmd, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        if sys.platform == "win32":
            lexer.escape = ""
        values["command"] = list(lexer)
    if source:
        values["sources"] = [str(path.absolute()) for path in source]
    values.update({key: value for key, value in overrides.items() if value is not None})
    return CuratorConfig.model_validate(values)


@curate_app.command("config")
def curate_config(
    store: Annotated[Path, typer.Option("--store")] = Path("."),
    provider: Annotated[CuratorProvider | None, typer.Option("--provider")] = None,
    model: Annotated[str | None, typer.Option("--model")] = None,
    source: Annotated[list[Path] | None, typer.Option("--source")] = None,
    no_sources: Annotated[bool, typer.Option("--no-sources", help="Clear saved sources.")] = False,
    domain: Annotated[str | None, typer.Option("--domain")] = None,
    cmd: Annotated[str | None, typer.Option("--cmd", help="Command with quoted arguments.")] = None,
    max_items: Annotated[int | None, typer.Option("--max-items", min=1, max=100)] = None,
    hygiene: Annotated[bool | None, typer.Option("--hygiene/--no-hygiene")] = None,
    evidence: Annotated[bool | None, typer.Option("--evidence/--no-evidence")] = None,
    gaps: Annotated[bool | None, typer.Option("--gaps/--no-gaps")] = None,
    enforce_budget: Annotated[
        bool | None, typer.Option("--enforce-budget/--no-enforce-budget")
    ] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Show curator settings or save the specified overrides in this store."""
    with _proposal_errors():
        if no_sources and source:
            raise ValueError("Choose either --source or --no-sources")
        config = _curator_options(
            store,
            provider=provider,
            model=model,
            source=source,
            domain=domain,
            cmd=cmd,
            max_items=max_items,
            include_hygiene=hygiene,
            include_evidence=evidence,
            include_gaps=gaps,
            enforce_budget=enforce_budget,
        )
        if no_sources:
            config.sources = []
        options = (provider, model, cmd, max_items, hygiene, evidence, gaps, enforce_budget)
        if no_sources or source or domain is not None or any(v is not None for v in options):
            save_curator_config(store, config)
    if as_json:
        typer.echo(config.model_dump_json(indent=2))
    else:
        for key, value in config.model_dump().items():
            typer.echo(f"{key} = {json.dumps(value, ensure_ascii=False)}")


def _configured_packet(
    store: Path,
    config: CuratorConfig,
    *,
    stage_evidence: bool,
    related_per_item: int = 3,
    today: str | None = None,
) -> CuratePacket:
    return build_curate_packet(
        store,
        sources=[Path(s) for s in config.sources],
        domain=config.domain,
        include_hygiene=config.include_hygiene,
        include_evidence=config.include_evidence,
        include_gaps=config.include_gaps,
        max_items=config.max_items,
        max_context_bytes=config.max_context_bytes,
        related_per_item=related_per_item,
        stage_evidence=stage_evidence,
        today=today,
    )


def _check_packet_output(out: Path, store: Path, sources: list[str]) -> None:
    dest = out.resolve()
    root = store.resolve()
    if out.is_symlink() or out.is_junction() or any(
        dest.is_relative_to(Path(source).resolve()) for source in sources
    ):
        raise ValueError("Packet output must be unlinked and outside read-only sources")
    if dest.is_relative_to(root):
        relative = dest.relative_to(root)
        protected = (*CANONICAL_DIRS, ".stonechisel", ".stonechisel.toml")
        if not relative.parts or relative.parts[0].casefold() in protected or (
            dest.exists() and dest.suffix.casefold() == ".md"
        ):
            raise ValueError("Packet output would overwrite protected store content")


@curate_app.command("packet")
def curate_packet(
    store: Annotated[Path, typer.Option("--store")] = Path("."),
    source: Annotated[list[Path] | None, typer.Option("--source")] = None,
    domain: Annotated[str | None, typer.Option("--domain", help="Default work.")] = None,
    max_items: Annotated[int | None, typer.Option("--max-items", min=1, max=100)] = None,
    max_context_bytes: Annotated[int | None, typer.Option("--max-context-bytes", min=1024)] = None,
    related_per_item: Annotated[int, typer.Option("--related-per-item", min=0)] = 3,
    stage_evidence: Annotated[bool, typer.Option("--stage-evidence")] = False,
    today: Annotated[str | None, typer.Option("--today", help="Check date (YYYY-MM-DD).")] = None,
    out: Annotated[Path | None, typer.Option("--out")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Prepare a JSON work packet with mandatory policies and related context."""
    with _proposal_errors():
        config = _curator_options(
            store,
            source=source,
            domain=domain,
            max_items=max_items,
            max_context_bytes=max_context_bytes,
        )
        if out is not None:
            _check_packet_output(out, store, config.sources)
        packet = _configured_packet(
            store,
            config,
            stage_evidence=stage_evidence,
            related_per_item=related_per_item,
            today=today,
        )
        rendered = packet.model_dump_json(indent=2)
        if out is not None:
            with _atomic_destination(out) as temp:
                temp.write_text(rendered, encoding="utf-8")
        if as_json or out is None:
            typer.echo(rendered)
        else:
            typer.echo(f"Wrote {len(packet.items)} items to {out}")


def _print_curate_report(report: CurateApplyReport, as_json: bool) -> None:
    if as_json:
        typer.echo(report.model_dump_json(indent=2))
        return
    typer.echo(
        f"Submitted={report.submitted_count} staged={len(report.staged_proposals)} "
        f"validated={len(report.validated_proposals)} rejected={len(report.rejected_proposals)} "
        f"blocked={len(report.blocked_submissions)}"
    )
    for pid in report.staged_proposals:
        typer.echo(pid)
    for blocked in report.blocked_submissions:
        typer.echo(f"Blocked {blocked.target_relpath}: {blocked.reason}")


@curate_app.command("apply")
def curate_apply(
    input_file: Annotated[Path | None, typer.Argument(help="Batch file or - for stdin.")] = None,
    store: Annotated[Path, typer.Option("--store")] = Path("."),
    validate: Annotated[bool, typer.Option("--validate/--no-validate")] = True,
    enforce_budget: Annotated[bool, typer.Option("--enforce-budget")] = False,
    compartment: Annotated[Compartment, typer.Option("--compartment")] = Compartment.WORK,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Stage a batch for review without promoting any proposals."""
    with _proposal_errors():
        text = (
            sys.stdin.read()
            if input_file is None or input_file == Path("-")
            else input_file.read_text(encoding="utf-8-sig")
        )
        report = apply_curate_batch(
            store,
            parse_curate_batch(text),
            validate=validate,
            enforce_budget=enforce_budget,
            compartment=compartment,
        )
    _print_curate_report(report, as_json)


@curate_app.command("run")
def curate_run(
    store: Annotated[Path, typer.Option("--store")] = Path("."),
    source: Annotated[list[Path] | None, typer.Option("--source")] = None,
    max_items: Annotated[int | None, typer.Option("--max-items", min=1, max=100)] = None,
    provider: Annotated[CuratorProvider | None, typer.Option("--provider")] = None,
    model: Annotated[str | None, typer.Option("--model")] = None,
    cmd: Annotated[str | None, typer.Option("--cmd")] = None,
    stage_evidence: Annotated[bool, typer.Option("--stage-evidence")] = False,
    validate: Annotated[bool, typer.Option("--validate/--no-validate")] = True,
    enforce_budget: Annotated[bool, typer.Option("--enforce-budget")] = False,
    timeout: Annotated[int, typer.Option("--timeout", min=1)] = 300,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Send a packet to a trusted curator command and quarantine its response."""
    with _proposal_errors():
        config = _curator_options(
            store, provider=provider, model=model, cmd=cmd, source=source, max_items=max_items
        )
        template = config.command or CURATOR_PRESETS[config.provider]["command_template"]
        if not template:
            raise ValueError("Provide --cmd for the custom provider")
        command = [arg.replace("{model}", config.model) for arg in template]
        packet = _configured_packet(store, config, stage_evidence=stage_evidence)
        report = run_curator_command(
            store,
            packet,
            command=command,
            timeout_sec=timeout,
            validate=validate,
            enforce_budget=enforce_budget or config.enforce_budget,
        )
    _print_curate_report(report, as_json)


@curate_app.command("utility")
def curate_utility(
    store: Annotated[Path, typer.Option("--store")] = Path("."),
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Summarize review events, net utility and remaining specialist budgets."""
    with _proposal_errors():
        summaries = summarize_utility(store)
    if as_json:
        typer.echo(json.dumps([row.model_dump(mode="json") for row in summaries], indent=2))
    else:
        for row in summaries:
            typer.echo(
                f"{row.specialist}  events={row.events}  net_utility={row.net_utility:.2f}  "
                f"has_budget={row.has_budget}"
            )


@keys_app.command("generate")
def keys_generate(
    output: Annotated[Path, typer.Argument(help="Destination path for the Ed25519 key file.")],
    overwrite: Annotated[
        bool, typer.Option("--overwrite", help="Overwrite an existing key file.")
    ] = False,
) -> None:
    """Generate and persist a new Ed25519 publisher keypair (owner-only permissions)."""
    kp = generate_publisher_keypair()
    try:
        saved = save_publisher_keypair(kp, output, overwrite=overwrite)
    except (CommonsError, OSError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from None
    typer.echo(json.dumps({"key_id": kp.key_id, "path": str(saved)}, indent=2))


@keys_app.command("show")
def keys_show(
    key_file: Annotated[Path, typer.Argument(help="Path to an existing publisher key file.")],
) -> None:
    """Inspect a saved publisher keypair's public key ID without printing private bytes."""
    try:
        kp = load_publisher_keypair(key_file)
    except (CommonsError, OSError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from None
    typer.echo(json.dumps({"key_id": kp.key_id, "path": str(key_file)}, indent=2))


@app.command()
def stage(
    pack_id: Annotated[str, typer.Argument(help="Common Context Pack identifier.")],
    tag: Annotated[str, typer.Option("--tag", help="Tag selecting published work pages.")],
    version_str: Annotated[str, typer.Option("--version", help="Pack semver version.")] = "0.1.0",
    store: Annotated[Path, typer.Option("--store", help="Owner store root.")] = Path("."),
    qid: Annotated[
        list[str] | None,
        typer.Option("--qid", help="QID attribute as category=value[:weight] (repeatable)."),
    ] = None,
    trials_file: Annotated[
        Path | None,
        typer.Option("--trials", help="JSON file containing CalibrationTrial list."),
    ] = None,
    max_bytes: Annotated[int, typer.Option("--max-bytes")] = 65536,
    min_trials: Annotated[int, typer.Option("--min-trials")] = 10,
) -> None:
    """Dry-run stage a Common Context Pack (SafePull scrub + QID risk + calibration summary)."""
    try:
        staged = stage_pack(
            store,
            pack_id=pack_id,
            version=version_str,
            tag=tag,
            qid_attributes=_parse_qid_specs(qid or []),
            trials=_load_trials(trials_file),
            max_bytes=max_bytes,
            min_trials=min_trials,
        )
    except (CommonsError, ValueError, OSError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from None
    summary = {
        "pack_id": staged.pack_id,
        "version": staged.version,
        "tag": staged.tag,
        "page_count": sum(1 for k in staged.files if k.startswith("pages/")),
        "pack_sha256": staged.qid_fingerprint.pack_sha256,
        "solo_qid_score": staged.qid_fingerprint.solo_risk_score,
        "calibration_status": staged.calibration.status,
        "calibration_reason": staged.calibration.reason,
        "turn0_broadcast": staged.turn0_broadcast,
    }
    typer.echo(json.dumps(summary, indent=2))


@app.command()
def publish(
    pack_id: Annotated[str, typer.Argument(help="Common Context Pack identifier.")],
    tag: Annotated[str, typer.Option("--tag", help="Tag selecting published work pages.")],
    key_file: Annotated[Path, typer.Option("--key", help="Publisher Ed25519 key file.")],
    version_str: Annotated[str, typer.Option("--version", help="Pack semver version.")] = "0.1.0",
    store: Annotated[Path, typer.Option("--store", help="Owner store root.")] = Path("."),
    qid: Annotated[
        list[str] | None,
        typer.Option("--qid", help="QID attribute as category=value[:weight] (repeatable)."),
    ] = None,
    trials_file: Annotated[
        Path | None,
        typer.Option("--trials", help="JSON file containing CalibrationTrial list."),
    ] = None,
    qid_threshold: Annotated[float, typer.Option("--qid-threshold")] = 4.0,
    max_bytes: Annotated[int, typer.Option("--max-bytes")] = 65536,
    min_trials: Annotated[int, typer.Option("--min-trials")] = 10,
    require_calibration: Annotated[
        bool, typer.Option("--require-calibration/--no-require-calibration")
    ] = True,
    enforce_ledger: Annotated[
        bool, typer.Option("--enforce-ledger/--no-enforce-ledger")
    ] = True,
) -> None:
    """Mint a signed, zero-ancestry Common Context Pack with Integrity, PCC & Calibration certs."""
    try:
        kp = load_publisher_keypair(key_file)
        staged = stage_pack(
            store,
            pack_id=pack_id,
            version=version_str,
            tag=tag,
            qid_attributes=_parse_qid_specs(qid or []),
            trials=_load_trials(trials_file),
            max_bytes=max_bytes,
            min_trials=min_trials,
        )
        pack_dir = publish_pack(
            store,
            staged,
            publisher_keypair=kp,
            qid_threshold=qid_threshold,
            enforce_cumulative_self_ledger=enforce_ledger,
            require_calibration=require_calibration,
        )
    except (CommonsError, ValueError, OSError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from None
    typer.echo(
        json.dumps(
            {
                "pack_dir": str(pack_dir),
                "pack_id": pack_id,
                "version": version_str,
                "publisher_key_id": kp.key_id,
                "solo_qid_score": staged.qid_fingerprint.solo_risk_score,
                "calibration_status": staged.calibration.status,
            },
            indent=2,
        )
    )


@app.command()
def fork(
    source_pack: Annotated[Path, typer.Argument(help="Existing verified pack directory to fork.")],
    dest: Annotated[Path, typer.Option("--dest", help="Destination directory for forked pack.")],
    key_file: Annotated[Path, typer.Option("--key", help="New publisher Ed25519 key file.")],
    version_str: Annotated[str, typer.Option("--version", help="New semver version.")],
    qid_threshold: Annotated[float, typer.Option("--qid-threshold")] = 4.0,
    require_calibration: Annotated[
        bool, typer.Option("--require-calibration/--no-require-calibration")
    ] = True,
) -> None:
    """Fork a verified Common Context Pack under a new publisher key while preserving ancestry."""
    try:
        kp = load_publisher_keypair(key_file)
        out = fork_pack(
            source_pack,
            dest_dir=dest,
            new_version=version_str,
            new_publisher_keypair=kp,
            qid_threshold=qid_threshold,
            require_calibration=require_calibration,
        )
    except (CommonsError, ValueError, OSError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from None
    typer.echo(json.dumps({"pack_dir": str(out), "publisher_key_id": kp.key_id}, indent=2))


@app.command()
def verify(
    pack_dir: Annotated[Path, typer.Argument(help="Path to a Common Context Pack directory.")],
    qid_threshold: Annotated[float, typer.Option("--qid-threshold")] = 4.0,
    require_calibration: Annotated[
        bool, typer.Option("--require-calibration/--no-require-calibration")
    ] = True,
    lean_binary: Annotated[
        Path | None,
        typer.Option("--lean-binary", help="Explicit path to Lean 4 pcc-check binary."),
    ] = None,
) -> None:
    """Independently verify a Common Context Pack offline (Merkle + Ed25519 + PCC + Calibration)."""
    report = verify_pack_offline(
        pack_dir,
        qid_threshold=qid_threshold,
        require_calibration=require_calibration,
        lean_binary=lean_binary,
    )
    typer.echo(report.model_dump_json(indent=2))
    if not report.ok:
        raise typer.Exit(code=1)


@app.command()
def mount(
    pack_dirs: Annotated[list[Path], typer.Argument(help="One or more Common Context Packs.")],
    store: Annotated[Path, typer.Option("--store", help="Consumer store root.")] = Path("."),
    qid_threshold: Annotated[float, typer.Option("--qid-threshold")] = 4.0,
    require_calibration: Annotated[
        bool, typer.Option("--require-calibration/--no-require-calibration")
    ] = True,
) -> None:
    """Verify, check cumulative QID composition safety, and mount Common Context Packs."""
    report = compose_and_mount_packs(
        store,
        pack_dirs,
        qid_threshold=qid_threshold,
        require_calibration=require_calibration,
    )
    typer.echo(report.model_dump_json(indent=2))
    if not report.ok:
        raise typer.Exit(code=1)


@app.command()
def mcp(
    store: Annotated[Path, typer.Option("--store", help="Store or repo root.")] = Path("."),
    role: Annotated[
        str, typer.Option("--role", help="MCP role (default: worker 2-tool).")
    ] = "worker",
    domain: Annotated[str, typer.Option("--domain", help="Isolated visibility domain.")] = "work",
    record_gaps: Annotated[bool, typer.Option("--record-gaps", help="Log misses locally.")] = False,
) -> None:
    """Run the zero-dependency Progressive Clarity MCP server over stdio."""
    run_mcp_stdio(store, role=role, domain=domain, record_gaps=record_gaps)


@app.command()
def demo() -> None:
    """Run a 1-second offline demo proving Progressive Clarity and fork-safe QID composition."""
    with tempfile.TemporaryDirectory(prefix="stonechisel-demo-") as tmp:
        base = Path(tmp)
        owner = base / "owner"
        consumer = base / "consumer"
        init_store(owner, in_place=False)
        init_store(consumer, in_place=False)

        write_okf_document(
            owner / "pages" / "systems.md",
            OKFMetadata(
                id="sys-01",
                title="Distributed Checkpointing",
                compartment=Compartment.WORK,
                trust=TrustState.HUMAN_REVIEWED,
                published=True,
                license="MIT",
                tags=["systems"],
            ),
            (
                "# Distributed Checkpointing\n\n"
                "Contact owner@private.example or see C:\\Users\\demo\\secret.txt.\n"
                "Use WAL mode and deterministic snapshots for zero-drift recovery.\n"
            ),
        )
        write_okf_document(
            owner / "pages" / "compilers.md",
            OKFMetadata(
                id="comp-01",
                title="Formal Verification Notes",
                compartment=Compartment.WORK,
                trust=TrustState.HUMAN_REVIEWED,
                published=True,
                license="MIT",
                tags=["compilers"],
            ),
            "# Formal Verification\n\nBind machine-checked PCC predicates to artifact hashes.\n",
        )

        trials = [
            CalibrationTrial(
                task_id=f"demo-{i:02d}", outcome="win", harm=False, evidence_sha256=f"{i:064x}"
            )
            for i in range(1, 13)
        ]
        k1 = generate_publisher_keypair()
        k2 = generate_publisher_keypair()

        sa = stage_pack(
            owner,
            pack_id="systems-pack",
            version="0.1.0",
            tag="systems",
            qid_attributes=[
                QidAttribute(category="role", value="staff-distributed-architect", weight=1.5),
                QidAttribute(category="region", value="reykjavik", weight=1.5),
            ],
            trials=trials,
        )
        pa = publish_pack(owner, sa, publisher_keypair=k1, enforce_cumulative_self_ledger=False)
        sb = stage_pack(
            owner,
            pack_id="compiler-pack",
            version="0.1.0",
            tag="compilers",
            qid_attributes=[
                QidAttribute(category="tenure", value="14-years", weight=1.5),
                QidAttribute(category="stack", value="lean4-zig-microkernel", weight=1.5),
            ],
            trials=trials,
        )
        pb = publish_pack(owner, sb, publisher_keypair=k1, enforce_cumulative_self_ledger=False)
        forked_a = fork_pack(
            pa,
            dest_dir=base / "forked-systems@0.1.1",
            new_version="0.1.1",
            new_publisher_keypair=k2,
        )

        solo_a = verify_pack_offline(forked_a)
        solo_b = verify_pack_offline(pb)
        composed = compose_and_mount_packs(consumer, [forked_a, pb], qid_threshold=4.0)

        summary = {
            "demo": "stonechisel-decisive-product-test",
            "pack_a_fork_solo_verified": solo_a.ok,
            "pack_a_solo_qid": solo_a.combined_qid_score,
            "pack_b_solo_verified": solo_b.ok,
            "pack_b_solo_qid": solo_b.combined_qid_score,
            "composed_ok": composed.ok,
            "composed_qid": composed.combined_qid_score,
            "qid_threshold": composed.qid_threshold,
            "violated_policies": composed.violated_policies,
            "evidence_sha256": composed.evidence_sha256,
        }
        typer.echo(json.dumps(summary, indent=2))
