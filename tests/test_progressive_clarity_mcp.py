"""Frozen Red Acceptance Oracle — Lane C: Progressive Clarity (L0-L3), Out-of-Band Invariants & 2-Tool MCP."""

from __future__ import annotations

import json
import statistics
import time
from io import StringIO
from pathlib import Path

from stonechisel.clarity import ProgressiveClarityEngine
from stonechisel.mcp import run_mcp_stdio
from stonechisel.models import Compartment, OKFMetadata, TrustState
from stonechisel.store import init_store, write_okf_document


def _seed_store(root: Path) -> Path:
    init_store(root, in_place=False)
    # Mandatory invariant policy (out-of-band, scope-matched)
    write_okf_document(
        root / "policies" / "prod-deploy.md",
        OKFMetadata(
            id="pol-prod-deploy",
            type="policy",
            title="Production Deploy Guardrail",
            compartment=Compartment.WORK,
            trust=TrustState.HUMAN_REVIEWED,
            published=True,
            mandatory_for=["deploy", "release"],
        ),
        "MANDATORY: Never deploy to production without dual sign-off and rollback plan.",
    )
    # Clean work docs
    for i in range(1, 25):
        write_okf_document(
            root / "pages" / f"topic_{i:02d}.md",
            OKFMetadata(
                id=f"topic-{i:02d}",
                title=f"Architecture Topic {i:02d}",
                compartment=Compartment.WORK,
                venture="alpha",
                trust=TrustState.HUMAN_REVIEWED,
                verified="2027-01-01",
                published=True,
                sources=[f"evidence/src_{i:02d}.md"],
            ),
            f"# Topic {i:02d}\n\n"
            f"Detailed engineering guide on shard_{i:02d} consensus and sqlite checkpointing.\n"
            + ("Extra architectural rationale paragraph. " * 30),
        )
    # Private doc that must NEVER leak to work/worker role
    write_okf_document(
        root / "pages" / "private_medical.md",
        OKFMetadata(
            id="priv-med-01",
            title="Private Medical",
            compartment=Compartment.HEALTH,
            venture="private",
            published=False,
        ),
        "CONFIDENTIAL_CANARY_HEALTH_9911 checkpointing notes.",
    )
    return root


def test_progressive_clarity_l0_l1_l2_l3_and_oob_invariants(tmp_path: Path) -> None:
    root = _seed_store(tmp_path / "clarity-store")
    engine = ProgressiveClarityEngine(root, domain="work", role="worker")

    # 1. L0 + L1 route: flat map under 8KB, opaque handles, NO private canary leak
    routed = engine.route("consensus sqlite checkpointing", scope="deploy", max_bytes=8192)
    assert routed.error is None
    assert routed.bytes_out <= 8192
    assert routed.topic_map
    assert routed.handles
    assert all(h.handle.startswith("UNIT-") for h in routed.handles)
    # Out-of-band mandatory invariant MUST be attached for scope="deploy" even though query didn't mention deploy!
    assert any(inv.id == "pol-prod-deploy" for inv in routed.mandatory_invariants)
    assert "CONFIDENTIAL_CANARY_HEALTH_9911" not in routed.model_dump_json()

    # 2. Fail-closed insufficient_budget when mandatory invariants exceed max_bytes (never silently truncate!)
    tiny = engine.route("consensus", scope="deploy", max_bytes=32)
    assert tiny.error == "insufficient_budget"
    assert tiny.handles == []

    # 3. L2 surgical slice vs L3 full document
    target_handle = routed.handles[0].handle
    sliced = engine.pull([target_handle], depth="slice", max_bytes=1200)
    full = engine.pull([target_handle], depth="full", max_bytes=8000)
    assert sliced.error is None and len(sliced.items) == 1
    assert full.error is None and len(full.items) == 1
    assert len(sliced.items[0].content) < len(full.items[0].content)
    assert sliced.items[0].sources

    # 4. Warm burst latency stays < 15ms median
    times_ms: list[float] = []
    for _ in range(10):
        t0 = time.perf_counter()
        res = engine.route("consensus sqlite checkpointing", max_bytes=8192)
        times_ms.append((time.perf_counter() - t0) * 1000.0)
        assert res.handles
    assert statistics.median(times_ms) < 15.0


def test_worker_mcp_exposes_strictly_two_tools_and_serves_jsonrpc(tmp_path: Path) -> None:
    root = _seed_store(tmp_path / "mcp-store")
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "route",
                "arguments": {"query": "sqlite checkpointing", "scope": "deploy"},
            },
        },
    ]
    stdin = StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    stdout = StringIO()
    run_mcp_stdio(root, role="worker", domain="work", stdin=stdin, stdout=stdout)

    lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(lines) == 3
    tools = lines[1]["result"]["tools"]
    tool_names = sorted(t["name"] for t in tools)
    assert tool_names == ["pull", "route"], (
        f"Worker MCP must expose strictly 2 tools, got {tool_names}"
    )
    route_payload = json.loads(lines[2]["result"]["content"][0]["text"])
    assert route_payload["handles"]
    assert any(inv["id"] == "pol-prod-deploy" for inv in route_payload["mandatory_invariants"])
    assert "CONFIDENTIAL_CANARY_HEALTH_9911" not in json.dumps(route_payload)
