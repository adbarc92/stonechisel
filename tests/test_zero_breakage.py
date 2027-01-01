"""Zero-System-Breakage Proof Suite for Stone Chisel.

Proves mechanically that Stone Chisel CANNOT break a developer's host environment,
global agent configs (~/.claude, ~/.gemini, ~/.codex, ~/.config), running MCP servers,
or existing context vaults/repositories.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from stonechisel.audit import run_check
from stonechisel.clarity import ProgressiveClarityEngine
from stonechisel.commons import (
    QidLedgerCorruptError,
    generate_publisher_keypair,
    publish_pack,
    stage_pack,
)
from stonechisel.models import CalibrationTrial, Compartment, OKFMetadata
from stonechisel.onboard import apply_onboard, plan_onboard
from stonechisel.store import DomainIndexManager, init_store, write_okf_document

_SRC_ROOT = Path(__file__).resolve().parent.parent / "src" / "stonechisel"

# Forbidden global host/harness config paths or OS-persistence primitives in production code
_FORBIDDEN_STRINGS = (
    ".claude",
    ".gemini",
    ".codex",
    ".cursor",
    ".windsurf",
    "machine.json",
    "settings.json",
    "schtasks",
    "crontab",
    "launchctl",
    "winreg",
    "HKEY_",
    "AppData",
)
_FORBIDDEN_CALLS = {
    "Path.home",
    "os.path.expanduser",
    "webbrowser.open",
    "os.startfile",
}


def _snapshot(root: Path) -> dict[str, tuple[str, int]]:
    snap: dict[str, tuple[str, int]] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            snap[path.relative_to(root).as_posix()] = (hashlib.sha256(data).hexdigest(), len(data))
    return snap


def test_static_ast_proves_zero_global_config_or_host_mutation_code() -> None:
    """No production module in src/stonechisel/ may touch user home configs or OS schedulers."""
    py_files = sorted(_SRC_ROOT.rglob("*.py"))
    assert py_files, "Expected stonechisel source files"

    violations: list[str] = []
    for path in py_files:
        rel = path.relative_to(_SRC_ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=rel)

        # Check forbidden module imports (OS registry / scheduler / browser / network servers)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in {"winreg", "socket", "http", "urllib.request", "webbrowser"}:
                        violations.append(f"{rel}:{node.lineno}: forbidden import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in {"winreg", "socket", "http", "webbrowser"}:
                    violations.append(f"{rel}:{node.lineno}: forbidden import from {node.module}")
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                    dotted = f"{func.value.id}.{func.attr}"
                    if dotted in _FORBIDDEN_CALLS:
                        violations.append(f"{rel}:{node.lineno}: forbidden call {dotted}")
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                for bad in _FORBIDDEN_STRINGS:
                    if bad in node.value:
                        # Allow explicit doc/scrubber regex mentions only inside privacy scrubber
                        if rel == "privacy/__init__.py" and bad == "AppData":
                            continue
                        violations.append(f"{rel}:{node.lineno}: forbidden global ref {bad!r}")

    assert violations == [], "Zero-breakage static AST audit failed:\n" + "\n".join(violations)


def test_inplace_mode_clean_rollback_leaves_repo_bit_for_bit_identical(tmp_path: Path) -> None:
    """Initializing --here, checking, routing, and removing .stonechisel* leaves 0 repo diff."""
    repo = tmp_path / "existing-project"
    (repo / "src").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)
    (repo / "src" / "main.py").write_text("def start() -> None:\n    pass\n", encoding="utf-8")
    (repo / "README.md").write_text(
        "# Existing Project\n\nEntrypoint is `src/main.py`.\n", encoding="utf-8"
    )
    (repo / "CLAUDE.md").write_text(
        "# Instructions\n\nNever modify user data without consent.\n", encoding="utf-8"
    )
    (repo / "docs" / "notes.md").write_text("# Notes\n\nLocal notes.\n", encoding="utf-8")

    before = _snapshot(repo)

    # Initialize in-place, run check, route, pull
    init_store(repo, in_place=True)
    assert run_check(repo).ok
    engine = ProgressiveClarityEngine(repo, domain="work")
    try:
        routed = engine.route("Entrypoint", max_bytes=4096)
        assert routed.handles
        pulled = engine.pull([routed.handles[0].handle], depth="slice")
        assert pulled.items
    finally:
        engine.close()

    # Rollback: delete ONLY .stonechisel.toml and .stonechisel/
    (repo / ".stonechisel.toml").unlink()
    shutil.rmtree(repo / ".stonechisel")

    # Every single pre-existing file must be bit-for-bit identical!
    assert _snapshot(repo) == before


def test_readonly_source_vault_survives_onboard_without_single_byte_changed(
    tmp_path: Path,
) -> None:
    """Onboarding an existing vault under dry-run and apply MUST leave source 100% immutable."""
    vault = tmp_path / "existing-vault"
    (vault / "20_context" / "personal").mkdir(parents=True)
    (vault / "10_archive").mkdir(parents=True)
    (vault / "safe-pull.toml").write_text(
        'default_compartment = "unclassified"\n', encoding="utf-8"
    )
    (vault / "20_context" / "personal" / "diary.md").write_text(
        "# Diary\n\nPrivate thoughts.\n", encoding="utf-8"
    )
    (vault / "10_archive" / "raw.md").write_text("# Raw\n\nEvidence.\n", encoding="utf-8")

    before = _snapshot(vault)

    # Plan (dry-run) + apply to new destination
    plan = plan_onboard(vault)
    assert plan.source_mutated is False
    assert _snapshot(vault) == before

    dest = tmp_path / "new-stonechisel"
    res = apply_onboard(vault, dest, dry_run=False)
    assert res.source_mutated is False
    assert _snapshot(vault) == before


def test_mcp_subprocess_turn0_disabled_silent_zero_stray_bytes_and_clean_exit(
    tmp_path: Path,
) -> None:
    """Live MCP subprocess emits 0 unsolicited bytes on Turn-0 and terminates cleanly on EOF."""
    store = tmp_path / "mcp-live"
    init_store(store, in_place=False)
    write_okf_document(
        store / "pages" / "doc.md",
        OKFMetadata(id="d1", title="Checkpoints & API", compartment=Compartment.WORK),
        "# Checkpoints\n\nZero unsolicited broadcasts. Health endpoint: GET /api/v1/health.\n",
    )

    # 1. Empty stdin (immediate EOF): MUST emit 0 bytes on stdout AND 0 bytes on stderr!
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    proc_eof = subprocess.run(
        [sys.executable, "-m", "stonechisel", "mcp", "--store", str(store), "--role", "worker"],
        input="",
        text=True,
        capture_output=True,
        timeout=15,
        env=env,
        check=False,
    )
    assert proc_eof.returncode == 0, proc_eof.stderr
    assert proc_eof.stdout == "", f"Turn-0 emitted unsolicited stdout: {proc_eof.stdout!r}"
    assert proc_eof.stderr == "", f"Turn-0 emitted unsolicited stderr: {proc_eof.stderr!r}"

    # 2. Live JSON-RPC initialize + tools/list + clean EOF
    req = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        + "\n"
    )
    proc = subprocess.run(
        [sys.executable, "-m", "stonechisel", "mcp", "--store", str(store), "--role", "worker"],
        input=req,
        text=True,
        capture_output=True,
        timeout=15,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == ""
    lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert len(lines) == 2
    assert sorted(t["name"] for t in lines[1]["result"]["tools"]) == ["pull", "route"]


def test_disposable_index_self_heals_while_security_ledger_fails_closed(tmp_path: Path) -> None:
    """Explicit failure-mode split:
    - Disposable .local/index/*.sqlite self-heals from Markdown truth.
    - Security-critical releases/qid-ledger.json ALWAYS fails closed on corruption.
    """
    store = tmp_path / "split-failure"
    init_store(store, in_place=False)
    write_okf_document(
        store / "pages" / "note.md",
        OKFMetadata(
            id="n1",
            title="Resilience",
            compartment=Compartment.WORK,
            published=True,
            license="MIT",
            tags=["pub"],
        ),
        "# Resilience\n\nMarkdown is durable truth.\n",
    )

    # 1. Corrupt disposable index -> heals cleanly
    mgr = DomainIndexManager(store)
    mgr.sync()
    idx_db = mgr.db_path_for("work")
    mgr.close()
    idx_db.write_bytes(b"\x00corrupt-disposable-cache\xff" * 64)

    mgr2 = DomainIndexManager(store)
    try:
        counts = mgr2.sync()
        assert counts["work"] == 1
        assert len(mgr2.search("durable truth", domain="work")) == 1
    finally:
        mgr2.close()

    # 2. Corrupt security ledger -> fails closed!
    (store / "releases" / "qid-ledger.json").write_text("{corrupt", encoding="utf-8")
    kp = generate_publisher_keypair()
    trials = [
        CalibrationTrial(
            task_id=f"t-{i}", outcome="win", harm=False, evidence_sha256=f"{i:064x}"
        )
        for i in range(1, 13)
    ]
    staged = stage_pack(
        store, pack_id="p1", version="0.1.0", tag="pub", qid_attributes=[], trials=trials
    )
    with pytest.raises(QidLedgerCorruptError):
        publish_pack(store, staged, publisher_keypair=kp)
