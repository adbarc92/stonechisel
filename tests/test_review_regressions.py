"""Regression tests locking all Stage 1+2 review findings and MCP REST-route compatibility."""

from __future__ import annotations

import json
import shutil
from io import StringIO
from pathlib import Path

from typer.testing import CliRunner

from stonechisel.audit import run_check
from stonechisel.cli import app
from stonechisel.mcp import run_mcp_stdio
from stonechisel.models import Compartment, OKFMetadata
from stonechisel.onboard import apply_onboard
from stonechisel.store import DomainIndexManager, init_store, write_okf_document


def test_sync_preserves_unrelated_sqlite_and_recreates_deleted_index_dir(tmp_path: Path) -> None:
    store = tmp_path / "store"
    init_store(store, in_place=False)
    write_okf_document(
        store / "pages" / "note.md",
        OKFMetadata(id="n1", title="Note", compartment=Compartment.WORK),
        "# Note\n\nDurable content.\n",
    )
    mgr = DomainIndexManager(store)
    try:
        # Unrelated SQLite file in index dir must NEVER be deleted
        unrelated = mgr.layout.index_dir / "backup.sqlite"
        unrelated.write_bytes(b"user-backup-bytes")
        counts = mgr.sync()
        assert counts["work"] == 1
        assert unrelated.read_bytes() == b"user-backup-bytes"

        # Deleting the entire disposable .local/index/ directory self-heals cleanly
        mgr.close()
        shutil.rmtree(mgr.layout.index_dir)
        assert not mgr.layout.index_dir.exists()
        counts2 = mgr.sync()
        assert counts2["work"] == 1
        assert len(mgr.search("Durable content", domain="work")) == 1
    finally:
        mgr.close()


def test_git_onboard_rewrites_relocated_adr_links_and_skips_hidden_dirs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "docs" / "adr").mkdir(parents=True)
    (repo / ".notes").mkdir(parents=True)
    (repo / ".notes" / "hidden.md").write_text("# Hidden\n\nDot dir note.\n", encoding="utf-8")
    (repo / "docs" / "adr" / "0001-wal.md").write_text(
        "# ADR 0001\n\nUse WAL.\n", encoding="utf-8"
    )
    (repo / "docs" / "guide.md").write_text(
        "# Guide\n\nSee [WAL ADR](adr/0001-wal.md) for rationale.\n", encoding="utf-8"
    )

    dest = tmp_path / "dest-store"
    res = apply_onboard(repo, dest, dry_run=False)
    # Hidden dot-directory skipped consistently with active-store discovery
    assert not (dest / "pages" / ".notes" / "hidden.md").exists()
    assert any(".notes" in w for w in res.warnings)
    # Relocated ADR link inside pages/docs/guide.md resolves cleanly under stonechisel check!
    report = run_check(dest)
    assert report.ok, report.findings


def test_uppercase_md_extension_wikilink_and_non_object_proposal_status(tmp_path: Path) -> None:
    store = tmp_path / "store"
    init_store(store, in_place=False)
    (store / "pages" / "Notes").mkdir(parents=True)
    (store / "pages" / "Notes" / "Design.MD").write_text(
        "# Design\n\nUppercase extension.\n", encoding="utf-8"
    )
    (store / "pages" / "Index.md").write_text(
        "# Index\n\nSee [[pages/Notes/Design]] and [[Design]].\n", encoding="utf-8"
    )
    report = run_check(store)
    assert report.ok, report.findings

    # Non-object proposal JSON ([] and null) must NOT crash `stonechisel status`
    (store / "proposals" / "list.json").write_text("[]", encoding="utf-8")
    (store / "proposals" / "null.json").write_text("null", encoding="utf-8")
    res = CliRunner().invoke(app, ["status", str(store), "--json"], color=False)
    assert res.exit_code == 0, res.output
    st = json.loads(res.output)
    assert st["pending_proposals"] == 2


def test_mcp_serves_legitimate_rest_route_docs_without_false_path_blocking(tmp_path: Path) -> None:
    store = tmp_path / "api-docs"
    init_store(store, in_place=False)
    write_okf_document(
        store / "pages" / "api.md",
        OKFMetadata(id="api-1", title="REST API", compartment=Compartment.WORK),
        "# REST API\n\nCheck GET /api/v1/health and POST /v2/sessions for liveness.\n",
    )
    reqs = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "route", "arguments": {"query": "health sessions"}},
        }
    ]
    stdout = StringIO()
    run_mcp_stdio(
        store,
        role="worker",
        domain="work",
        stdin=StringIO(json.dumps(reqs[0]) + "\n"),
        stdout=stdout,
    )
    reply = json.loads(stdout.getvalue().strip())
    assert "result" in reply, reply
    payload = json.loads(reply["result"]["content"][0]["text"])
    assert len(payload["handles"]) == 1
    assert "/api/v1/health" in payload["handles"][0]["summary"]
