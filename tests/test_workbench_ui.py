"""Frozen Red Oracle — Minimal BYO-Agent Workbench UI and batch decision application."""

from __future__ import annotations

import json
import re
from pathlib import Path

from typer.testing import CliRunner

from stonechisel.clarity import ProgressiveClarityEngine
from stonechisel.cli import app
from stonechisel.gardener import GardenerRuntime, save_curator_config
from stonechisel.models import (
    Compartment,
    CuratorConfig,
    OKFMetadata,
    ProposalState,
    SpecialistRole,
    TrustState,
)
from stonechisel.store import init_store, write_okf_document
from stonechisel.ui import build_workbench_html, write_workbench_html

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_REPO_ROOT = Path(__file__).resolve().parent.parent


def _cli(*args: str, exit_code: int = 0) -> str:
    res = CliRunner().invoke(app, list(args), color=False, env={"NO_COLOR": "1", "TERM": "dumb"})
    out = _ANSI_RE.sub("", res.output)
    assert res.exit_code == exit_code, (out, res.exception)
    return out


def test_workbench_html_embeds_store_state_presets_and_escapes_script_xss(
    tmp_path: Path,
) -> None:
    store = tmp_path / "store"
    src = tmp_path / "notes"
    init_store(store, in_place=False)
    src.mkdir()

    write_okf_document(
        store / "pages" / "guide.md",
        OKFMetadata(
            id="guide-1",
            title="Durability Guide",
            compartment=Compartment.WORK,
            trust=TrustState.HUMAN_REVIEWED,
        ),
        "# Durability Guide\n\nExisting approved body.\n",
    )
    (src / "new-topic.md").write_text("# New Topic\n\nFresh context.\n", encoding="utf-8")

    # Seed a proposal containing a hostile </script> XSS attempt
    gardener = GardenerRuntime(store)
    prop = gardener.propose(
        specialist=SpecialistRole.GROW,
        target_relpath="pages/guide.md",
        action="update",
        title="XSS </script><img src=x onerror=alert(1)> Test",
        content="# Updated\n\n</script><script>alert(1)</script>\n",
        evidence_roots=["evidence/src.md"],
    )
    gardener.validate_proposal(prop.proposal_id)

    save_curator_config(
        store,
        CuratorConfig(provider="codex", model="gpt-6.3-astra", sources=[str(src)]),
    )

    eng = ProgressiveClarityEngine(store, domain="work", record_gaps=True)
    try:
        eng.route("missing topic")
    finally:
        eng.close()

    html = build_workbench_html(store, sources=[src], domain="work")
    assert html.lstrip().lower().startswith("<!doctype html>")
    # Zero external CDN links — must work 100% offline
    assert "https://cdn." not in html
    assert "https://unpkg.com" not in html
    # XSS script breakout must be escaped inside embedded JSON payload
    assert "</script><script>alert(1)</script>" not in html
    assert "</script><img" not in html

    # All 5 BYO curator presets and core panels must appear
    for token in (
        "Codex (Astra)",
        "Claude Code",
        "Gemini CLI",
        "Ollama (Local)",
        "Custom CLI",
        prop.proposal_id,
        "missing topic",
        "apply-decisions",
    ):
        assert token in html, f"Workbench HTML missing expected token: {token!r}"

    out_file = write_workbench_html(store, store / ".local" / "workbench.html", sources=[src])
    assert out_file.is_file()
    assert out_file.read_text(encoding="utf-8").startswith("<!doctype html>")


def test_cli_ui_and_proposals_apply_decisions_end_to_end(tmp_path: Path) -> None:
    store = tmp_path / "store"
    init_store(store, in_place=False)
    gardener = GardenerRuntime(store)

    p_approve = gardener.propose(
        specialist=SpecialistRole.GROW,
        target_relpath="pages/approved.md",
        action="create",
        title="Approve Me",
        content="# Approved\n\nGood synthesis.\n",
        evidence_roots=["evidence/a.md"],
    )
    gardener.validate_proposal(p_approve.proposal_id)

    p_reject = gardener.propose(
        specialist=SpecialistRole.PRUNE,
        target_relpath="pages/rejected.md",
        action="create",
        title="Reject Me",
        content="# Rejected\n\nLow signal.\n",
        evidence_roots=["evidence/b.md"],
    )
    gardener.validate_proposal(p_reject.proposal_id)

    p_unvalidated = gardener.propose(
        specialist=SpecialistRole.INGEST,
        target_relpath="pages/unval.md",
        action="create",
        title="Still Quarantined",
        content="# Quarantined\n\nNeeds validation first.\n",
        evidence_roots=["evidence/c.md"],
    )

    # 1. Generate workbench HTML via CLI
    ui_meta = json.loads(_cli("ui", "--store", str(store), "--json"))
    wb_path = Path(ui_meta["path"])
    assert wb_path.is_file()
    assert ui_meta["proposals"] == 3

    # 2. Exported decisions JSON applied cleanly via CLI (fail-closed on unvalidated approve)
    decisions_file = tmp_path / "decisions.json"
    decisions_file.write_text(
        json.dumps(
            {
                "decisions": [
                    {"proposal_id": p_approve.proposal_id, "decision": "approve"},
                    {
                        "proposal_id": p_reject.proposal_id,
                        "decision": "reject",
                        "reason": "Too noisy",
                    },
                    {"proposal_id": p_unvalidated.proposal_id, "decision": "approve"},
                ]
            }
        ),
        encoding="utf-8",
    )

    res = json.loads(
        _cli(
            "proposals",
            "apply-decisions",
            str(decisions_file),
            "--store",
            str(store),
            "--json",
        )
    )
    by_id = {item["proposal_id"]: item for item in res["results"]}
    assert by_id[p_approve.proposal_id]["ok"] is True
    assert by_id[p_approve.proposal_id]["state"] == ProposalState.APPROVED.value
    assert (store / "pages" / "approved.md").is_file()

    assert by_id[p_reject.proposal_id]["ok"] is True
    assert by_id[p_reject.proposal_id]["state"] == ProposalState.REJECTED.value

    # Unvalidated proposal MUST fail closed rather than silently promoting
    assert by_id[p_unvalidated.proposal_id]["ok"] is False
    assert not (store / "pages" / "unval.md").exists()

    # README documents curate + minimal UI
    readme = (_REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for required in ("stonechisel curate", "stonechisel ui", "apply-decisions"):
        assert required in readme, f"README.md missing {required!r}"
