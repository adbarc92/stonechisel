"""End-to-end CLI parity tests for onboard, ingest, tend/approve, keys, commons, and status."""

from __future__ import annotations

import json
import re
from pathlib import Path

from typer.testing import CliRunner

from stonechisel.cli import app
from stonechisel.models import Compartment, OKFMetadata, TrustState
from stonechisel.store import init_store, write_okf_document

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _cli(*args: str, exit_code: int = 0) -> str:
    res = CliRunner().invoke(app, list(args), color=False, env={"NO_COLOR": "1", "TERM": "dumb"})
    out = _ANSI_RE.sub("", res.output)
    assert res.exit_code == exit_code, (out, res.exception)
    return out


def test_cli_onboard_ingest_tend_approve_and_status(tmp_path: Path) -> None:
    # 1. Onboard synthetic Obsidian vault (dry-run default, then --apply)
    vault = tmp_path / "obs"
    (vault / ".obsidian").mkdir(parents=True)
    (vault / "NoteA.md").write_text("# Note A\n\nSee [[NoteB]].\n", encoding="utf-8")
    (vault / "NoteB.md").write_text("# Note B\n\nDetails here.\n", encoding="utf-8")

    plan = json.loads(_cli("onboard", str(vault), "--json"))
    assert plan["detected_kind"] == "obsidian"
    assert plan["source_mutated"] is False

    dest = tmp_path / "store"
    applied = json.loads(_cli("onboard", str(vault), "--dest", str(dest), "--apply", "--json"))
    assert applied["dry_run"] is False
    assert applied["source_mutated"] is False
    assert (dest / "pages" / "NoteA.md").is_file()

    # 2. Ingest a new file into existing store (dry-run then --apply)
    inbox = tmp_path / "inbox.md"
    inbox.write_text("# Inbox Note\n\nBenchmarked 1.2ms latency.\n", encoding="utf-8")
    dry_ing = json.loads(_cli("ingest", str(inbox), "--store", str(dest), "--json"))
    assert dry_ing["dry_run"] is True

    app_ing = json.loads(_cli("ingest", str(inbox), "--store", str(dest), "--apply", "--json"))
    assert app_ing["dry_run"] is False
    assert len(app_ing["quarantined_proposals"]) == 1

    # 3. Tend + Approve workflow via CLI
    tended = json.loads(
        _cli(
            "tend",
            "pages/new_page.md",
            "--title",
            "New Page",
            "--content",
            "# New Page\n\nClean content.\n",
            "--evidence",
            "evidence/src.md",
            "--store",
            str(dest),
        )
    )
    assert tended["state"] == "validated"
    approved = json.loads(_cli("approve", tended["proposal_id"], "--store", str(dest)))
    assert approved["state"] == "approved"
    assert (dest / "pages" / "new_page.md").is_file()

    # 4. Status command reports accurate store health
    st = json.loads(_cli("status", str(dest), "--json"))
    assert st["in_place"] is False
    assert st["turn0_broadcast"] == "disabled_silent"
    assert st["total_docs"] >= 3
    assert st["pending_proposals"] == 1
    assert st["qid_ledger_ok"] is True


def test_cli_keys_stage_publish_fork_verify_and_mount_flow(tmp_path: Path) -> None:
    owner = tmp_path / "owner"
    consumer = tmp_path / "consumer"
    init_store(owner, in_place=False)
    init_store(consumer, in_place=False)

    write_okf_document(
        owner / "pages" / "guide.md",
        OKFMetadata(
            id="guide-1",
            title="WAL Checkpoints",
            compartment=Compartment.WORK,
            trust=TrustState.HUMAN_REVIEWED,
            published=True,
            license="MIT",
            tags=["sqlite"],
        ),
        "# WAL Checkpoints\n\nAlways sync before snapshot.\n",
    )

    trials_file = tmp_path / "trials.json"
    trials_file.write_text(
        json.dumps(
            [
                {
                    "task_id": f"t-{i:02d}",
                    "outcome": "win",
                    "harm": False,
                    "evidence_sha256": f"{i:064x}",
                }
                for i in range(1, 13)
            ]
        ),
        encoding="utf-8",
    )

    k1_path = tmp_path / "k1.key.json"
    k2_path = tmp_path / "k2.key.json"
    k1 = json.loads(_cli("keys", "generate", str(k1_path)))
    k1_shown = json.loads(_cli("keys", "show", str(k1_path)))
    assert k1["key_id"] == k1_shown["key_id"]
    json.loads(_cli("keys", "generate", str(k2_path)))

    staged = json.loads(
        _cli(
            "stage",
            "sqlite-pack",
            "--tag",
            "sqlite",
            "--version",
            "0.1.0",
            "--store",
            str(owner),
            "--qid",
            "role=systems-eng:1.2",
            "--trials",
            str(trials_file),
        )
    )
    assert staged["calibration_status"] == "admitted"
    assert staged["solo_qid_score"] == 1.2

    pub = json.loads(
        _cli(
            "publish",
            "sqlite-pack",
            "--tag",
            "sqlite",
            "--version",
            "0.1.0",
            "--store",
            str(owner),
            "--key",
            str(k1_path),
            "--qid",
            "role=systems-eng:1.2",
            "--trials",
            str(trials_file),
        )
    )
    pack_dir = Path(pub["pack_dir"])
    assert pack_dir.is_dir()

    forked_dir = tmp_path / "sqlite-pack@0.1.1"
    forked = json.loads(
        _cli(
            "fork",
            str(pack_dir),
            "--dest",
            str(forked_dir),
            "--version",
            "0.1.1",
            "--key",
            str(k2_path),
        )
    )
    assert Path(forked["pack_dir"]) == forked_dir

    ver = json.loads(_cli("verify", str(forked_dir)))
    assert ver["ok"] is True
    assert ver["integrity_ok"] is True
    assert ver["pcc_ok"] is True

    mounted = json.loads(_cli("mount", str(forked_dir), "--store", str(consumer)))
    assert mounted["ok"] is True

    st = json.loads(_cli("status", str(consumer), "--json"))
    assert "sqlite-pack@0.1.1" in st["mounted_packs"]
