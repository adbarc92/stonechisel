"""End-to-end CLI tests covering init, check, route, pull, demo, and verify."""

from __future__ import annotations

import json
import re
from pathlib import Path

from typer.testing import CliRunner

from stonechisel.cli import app

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _cli(*args: str, exit_code: int = 0) -> str:
    res = CliRunner().invoke(app, list(args), color=False, env={"NO_COLOR": "1", "TERM": "dumb"})
    out = _ANSI_RE.sub("", res.output)
    assert res.exit_code == exit_code, (out, res.exception)
    return out


def test_cli_demo_proves_decisive_product_test_offline() -> None:
    out = _cli("demo")
    data = json.loads(out)
    assert data["pack_a_fork_solo_verified"] is True
    assert data["pack_b_solo_verified"] is True
    assert data["composed_ok"] is False
    assert data["composed_qid"] > data["qid_threshold"]
    assert "cumulative_qid_composition_exceeded" in data["violated_policies"]
    assert len(data["evidence_sha256"]) == 64


def test_cli_inplace_init_check_route_pull_flow(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "src").mkdir()
    (repo / "src" / "cache.py").write_text("def warmup() -> None:\n    pass\n", encoding="utf-8")
    (repo / "README.md").write_text(
        "# Cache Service\n\nWarmup runs via `src/cache.py` using WAL checkpoints.\n",
        encoding="utf-8",
    )

    assert "in-place" in _cli("init", str(repo), "--here")
    assert "OK" in _cli("check", str(repo), "--strict")

    routed = json.loads(_cli("route", "WAL checkpoints", "--store", str(repo)))
    assert routed["handles"]
    handle = routed["handles"][0]["handle"]

    pulled = json.loads(_cli("pull", handle, "--store", str(repo), "--depth", "slice"))
    assert len(pulled["items"]) == 1
    assert "WAL checkpoints" in pulled["items"][0]["content"]
