"""Stone Chisel CLI — minimal, sharp surface for living context and verified Common Context."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Annotated, Literal

import typer

from stonechisel import __version__
from stonechisel.audit import run_check
from stonechisel.clarity import ProgressiveClarityEngine
from stonechisel.commons import (
    compose_and_mount_packs,
    fork_pack,
    generate_publisher_keypair,
    publish_pack,
    stage_pack,
    verify_pack_offline,
)
from stonechisel.gardener import GardenerRuntime
from stonechisel.mcp import run_mcp_stdio
from stonechisel.models import (
    CalibrationTrial,
    Compartment,
    OKFMetadata,
    QidAttribute,
    SpecialistRole,
    TrustState,
)
from stonechisel.store import init_store, write_okf_document

app = typer.Typer(
    name="stonechisel",
    help=(
        "Carve living truth out of noise: sovereign OKF context store, quarantined gardeners, "
        "Progressive Clarity MCP, and verified Common Context Packs."
    ),
    no_args_is_help=True,
    add_completion=False,
)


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
        status = "OK" if report.ok else f"FAIL ({len(report.findings)} findings)"
        typer.echo(f"stonechisel check ({report.docs_checked} docs): {status}")
        for f in report.findings:
            typer.echo(f"  [{f.kind}] {f.file}:{f.line} — {f.message}")
    if strict and not report.ok:
        raise typer.Exit(code=1)


@app.command()
def route(
    query: Annotated[str, typer.Argument(help="Topic or question to orient on.")],
    store: Annotated[Path, typer.Option("--store", help="Store or repo root.")] = Path("."),
    domain: Annotated[str, typer.Option("--domain", help="Isolated visibility domain.")] = "work",
    scope: Annotated[str | None, typer.Option("--scope", help="Mandatory invariant scope.")] = None,
    max_bytes: Annotated[int, typer.Option("--max-bytes", help="Strict JSON byte cap.")] = 8192,
) -> None:
    """Progressive Clarity L0 topic map + L1 opaque handles with out-of-band invariants."""
    engine = ProgressiveClarityEngine(store, domain=domain)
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
def tend(
    target_relpath: Annotated[str, typer.Argument(help="Target pages/ or decisions/ path.")],
    title: Annotated[str, typer.Option("--title", help="Proposal title.")],
    content: Annotated[str, typer.Option("--content", help="Proposed Markdown body.")],
    evidence: Annotated[
        list[str], typer.Option("--evidence", help="Transitive provenance evidence root.")
    ],
    specialist: Annotated[
        SpecialistRole, typer.Option("--specialist", help="Gardener specialist role.")
    ] = SpecialistRole.GROW,
    store: Annotated[Path, typer.Option("--store", help="Store root.")] = Path("."),
    validate: Annotated[
        bool, typer.Option("--validate", help="Immediately run deterministic quarantine gate.")
    ] = True,
) -> None:
    """Stage a quarantined Gardener proposal under proposals/ (never edits approved docs)."""
    gardener = GardenerRuntime(store)
    prop = gardener.propose(
        specialist=specialist,
        target_relpath=target_relpath,
        action="update",
        title=title,
        content=content,
        evidence_roots=evidence,
    )
    if validate:
        prop = gardener.validate_proposal(prop.proposal_id)
    typer.echo(prop.model_dump_json(indent=2))
    if prop.state.value == "rejected":
        raise typer.Exit(code=1)


@app.command()
def verify(
    pack_dir: Annotated[Path, typer.Argument(help="Path to a Common Context Pack directory.")],
    qid_threshold: Annotated[float, typer.Option("--qid-threshold")] = 4.0,
    require_calibration: Annotated[
        bool, typer.Option("--require-calibration/--no-require-calibration")
    ] = True,
) -> None:
    """Independently verify a Common Context Pack offline (Merkle + Ed25519 + PCC + Calibration)."""
    report = verify_pack_offline(
        pack_dir, qid_threshold=qid_threshold, require_calibration=require_calibration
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
) -> None:
    """Run the zero-dependency Progressive Clarity MCP server over stdio."""
    run_mcp_stdio(store, role=role, domain=domain)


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
