"""Frozen Red Oracle — Lane 2: Store Revocation, Self-Healing, Live Policies, MCP Fuzz & Perf."""

from __future__ import annotations

import json
import re
import statistics
import time
from io import StringIO
from pathlib import Path

from stonechisel.clarity import ProgressiveClarityEngine
from stonechisel.mcp import run_mcp_stdio
from stonechisel.models import Compartment, OKFMetadata, TrustState
from stonechisel.store import DomainIndexManager, init_store, write_okf_document


def test_empty_domain_revocation_purges_stale_sqlite_on_reclassification(tmp_path: Path) -> None:
    """Reclassifying ALL work docs to personal MUST purge work.sqlite so no private text stays."""
    store = tmp_path / "revoke-store"
    init_store(store, in_place=False)
    doc_path = store / "pages" / "secret_move.md"
    write_okf_document(
        doc_path,
        OKFMetadata(
            id="move-1",
            title="Sensitive Draft",
            compartment=Compartment.WORK,
            trust=TrustState.HUMAN_REVIEWED,
        ),
        "# Sensitive Draft\n\nCANARY_RECLASSIFIED_TOKEN_7744 details.\n",
    )
    mgr = DomainIndexManager(store)
    mgr.sync()
    hits = mgr.search("CANARY_RECLASSIFIED_TOKEN_7744", domain="work")
    assert len(hits) == 1
    # Handle upgraded to 12 hex chars (48-bit collision resistance)
    assert re.fullmatch(r"UNIT-[0-9a-f]{12}", hits[0].handle)

    # Reclassify the ONLY work document to personal -> work domain becomes empty!
    write_okf_document(
        doc_path,
        OKFMetadata(
            id="move-1",
            title="Sensitive Draft",
            compartment=Compartment.PERSONAL,
            trust=TrustState.HUMAN_REVIEWED,
        ),
        "# Sensitive Draft\n\nCANARY_RECLASSIFIED_TOKEN_7744 details.\n",
    )
    mgr.sync()
    assert mgr.search("CANARY_RECLASSIFIED_TOKEN_7744", domain="work") == []
    # Also verify work.sqlite does not retain the reclassified bytes on disk
    work_db = mgr.db_path_for("work")
    if work_db.is_file():
        assert b"CANARY_RECLASSIFIED_TOKEN_7744" not in work_db.read_bytes()
    assert len(mgr.search("CANARY_RECLASSIFIED_TOKEN_7744", domain="personal")) == 1
    mgr.close()


def test_corrupt_disposable_sqlite_index_self_heals_from_markdown_truth(tmp_path: Path) -> None:
    store = tmp_path / "heal-store"
    init_store(store, in_place=False)
    write_okf_document(
        store / "pages" / "guide.md",
        OKFMetadata(id="g1", title="Durable Truth", compartment=Compartment.WORK),
        "# Durable Truth\n\nMarkdown survives disposable sqlite corruption.\n",
    )
    mgr = DomainIndexManager(store)
    mgr.sync()
    db_path = mgr.db_path_for("work")
    mgr.close()

    # Corrupt the disposable .local/index/work.sqlite file
    db_path.write_bytes(b"CORRUPT_NOT_SQLITE_HEADER" * 100)

    engine = ProgressiveClarityEngine(store, domain="work")
    try:
        res = engine.route("disposable sqlite corruption")
        assert res.error is None
        assert len(res.handles) == 1
    finally:
        engine.close()


def test_live_policy_hot_reload_and_exact_bytes_out_budget_fuzzing(tmp_path: Path) -> None:
    store = tmp_path / "clarity-fuzz"
    init_store(store, in_place=False)
    write_okf_document(
        store / "pages" / "unicode_doc.md",
        OKFMetadata(
            id="uni-1",
            title='Quotes "and" Unicode \u2014 \u2699\ufe0f Guide',
            compartment=Compartment.WORK,
            sources=["evidence/a.md"],
        ),
        (
            "# Unicode & Escaping\n\n"
            'Line with "escaped quotes", backslashes \\\\, emoji \U0001f680, '
            "and multi-byte UTF-8 \u65e5\u672c\u8a9e text. "
            * 12
        ),
    )

    engine = ProgressiveClarityEngine(store, domain="work")
    try:
        # Before adding policy, scope="delete" has no mandatory invariant
        before = engine.route("Unicode", scope="delete", max_bytes=4096)
        assert before.mandatory_invariants == []

        # Add a brand-new mandatory policy WHILE engine is running
        write_okf_document(
            store / "policies" / "no-delete.md",
            OKFMetadata(
                id="pol-no-delete",
                type="policy",
                title="No Delete Without Backup",
                compartment=Compartment.WORK,
                mandatory_for=["delete"],
            ),
            "MANDATORY: Verify immutable backup before deleting any dataset.",
        )
        after = engine.route("Unicode", scope="delete", max_bytes=4096)
        assert any(inv.id == "pol-no-delete" for inv in after.mandatory_invariants)

        # Exact bytes_out invariant across wide range of boundary budgets
        handle = after.handles[0].handle
        for budget in (0, 1, 16, 64, 128, 256, 384, 512, 1024, 4096):
            r = engine.route("Unicode", scope="delete", max_bytes=budget)
            if r.error is None:
                raw = r.model_dump_json().encode("utf-8")
                assert r.bytes_out == len(raw) <= budget
            else:
                assert r.error == "insufficient_budget"

            for depth in ("slice", "full"):
                p = engine.pull([handle], depth=depth, scope="delete", max_bytes=budget)
                if p.error is None:
                    raw = p.model_dump_json().encode("utf-8")
                    assert p.bytes_out == len(raw) <= budget
                else:
                    assert p.error == "insufficient_budget"
    finally:
        engine.close()


def test_mcp_jsonrpc_adversarial_fuzzing_survives_and_never_leaks_paths(tmp_path: Path) -> None:
    store = tmp_path / "mcp-fuzz"
    init_store(store, in_place=False)
    write_okf_document(
        store / "pages" / "ok.md",
        OKFMetadata(id="ok-1", title="Recovery", compartment=Compartment.WORK),
        "# Recovery\n\nMCP survives malformed and oversized payloads cleanly.\n",
    )

    oversized_line = '{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"x":"' + (
        "A" * 1_200_000
    ) + '"}}'
    deeply_nested = "[" * 600 + "]" * 600
    lines = [
        "not json at all",
        "42",
        "null",
        deeply_nested,
        oversized_line,
        json.dumps({"jsonrpc": "2.0", "id": True, "method": "tools/list"}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "id": 10, "method": "unknown/method", "params": {}}),
        json.dumps(
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "exec_shell"}}
        ),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "route", "arguments": {"query": 12345}},
            }
        ),
        # Final valid request proves the server survived every adversarial line!
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 100,
                "method": "tools/call",
                "params": {"name": "route", "arguments": {"query": "Recovery"}},
            }
        ),
    ]
    stdin = StringIO("\n".join(lines) + "\n")
    stdout = StringIO()
    run_mcp_stdio(store, role="worker", domain="work", stdin=stdin, stdout=stdout)

    out_text = stdout.getvalue()
    # Must NEVER leak host filesystem paths in error messages
    assert str(store) not in out_text
    responses = [json.loads(line) for line in out_text.splitlines() if line.strip()]
    # Notification produced no reply; final id=100 succeeded cleanly!
    final = [r for r in responses if r.get("id") == 100]
    assert len(final) == 1 and "result" in final[0]
    payload = json.loads(final[0]["result"]["content"][0]["text"])
    assert len(payload["handles"]) == 1


def test_perf_oracle_500_doc_sync_and_route_ratchet(tmp_path: Path) -> None:
    """Frozen perf-audit benchmark oracle on 500 multi-domain documents."""
    store = tmp_path / "perf-500"
    init_store(store, in_place=False)
    for i in range(250):
        write_okf_document(
            store / "pages" / f"work_{i:03d}.md",
            OKFMetadata(
                id=f"w-{i:03d}",
                title=f"Checkpoint Guide {i:03d}",
                compartment=Compartment.WORK,
                verified="2027-01-01",
            ),
            f"# Guide {i:03d}\n\nWAL checkpoint durability shard_{i:03d}.\n",
        )
        write_okf_document(
            store / "pages" / f"pers_{i:03d}.md",
            OKFMetadata(
                id=f"p-{i:03d}",
                title=f"Personal Note {i:03d}",
                compartment=Compartment.PERSONAL,
            ),
            f"# Personal {i:03d}\n\nPrivate diary WAL checkpoint shard_{i:03d}.\n",
        )

    mgr = DomainIndexManager(store)
    try:
        t0 = time.perf_counter()
        counts = mgr.sync()
        cold_ms = (time.perf_counter() - t0) * 1000.0
        assert counts["work"] == 250 and counts["personal"] == 250

        noop_times = []
        for _ in range(5):
            t0 = time.perf_counter()
            mgr.sync()
            noop_times.append((time.perf_counter() - t0) * 1000.0)
        warm_noop_ms = statistics.median(noop_times)

        edit_times = []
        for k in range(3):
            write_okf_document(
                store / "pages" / "work_000.md",
                OKFMetadata(
                    id="w-000",
                    title=f"Checkpoint Guide 000 rev {k}",
                    compartment=Compartment.WORK,
                    verified="2027-01-01",
                ),
                f"# Guide 000 rev {k}\n\nWAL checkpoint durability updated {k}.\n",
            )
            t0 = time.perf_counter()
            mgr.sync()
            edit_times.append((time.perf_counter() - t0) * 1000.0)
        single_edit_ms = statistics.median(edit_times)
    finally:
        mgr.close()

    # Structural perf ceilings (baseline 500-doc equiv: ~3880ms cold / ~1220ms noop / ~1120ms edit)
    assert cold_ms < 2000.0, f"cold_sync too slow: {cold_ms:.1f}ms"
    assert warm_noop_ms < 250.0, f"warm_noop_sync too slow: {warm_noop_ms:.1f}ms"
    assert single_edit_ms < 300.0, f"single_edit_sync too slow: {single_edit_ms:.1f}ms"
