"""Frozen Red Oracle — Seek baselining, curate dedup/cursor advance, and runner hardening."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from typer.testing import CliRunner

from stonechisel.cli import app
from stonechisel.gardener import (
    CURATOR_PRESETS,
    GardenerRuntime,
    baseline_sources,
    build_curate_packet,
    run_curator_command,
    seek_context,
)
from stonechisel.gardener._curate import parse_curate_batch
from stonechisel.onboard import apply_onboard
from stonechisel.store import init_store

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _cli(*args: str, exit_code: int = 0) -> str:
    res = CliRunner().invoke(app, list(args), color=False, env={"NO_COLOR": "1", "TERM": "dumb"})
    out = _ANSI_RE.sub("", res.output)
    assert res.exit_code == exit_code, (out, res.exception)
    return out


def test_seek_baseline_and_onboard_cursor_prevent_spurious_source_new_flood(
    tmp_path: Path,
) -> None:
    src = tmp_path / "vault"
    (src / ".obsidian").mkdir(parents=True)
    (src / "existing.md").write_text("# Existing\n\nAlready imported.\n", encoding="utf-8")

    # 1. Onboarding seeds the seek cursor so immediate seek reports 0 spurious source-new items
    store = tmp_path / "onboarded"
    apply_onboard(src, store, dry_run=False)
    after_onboard = seek_context(store, sources=[src], dry_run=True)
    assert [c for c in after_onboard.candidates if c.kind == "source-new"] == []

    # Editing an onboarded file DOES trigger source-modified!
    (src / "existing.md").write_text("# Existing\n\nUpdated body.\n", encoding="utf-8")
    after_edit = seek_context(store, sources=[src], dry_run=True)
    assert len([c for c in after_edit.candidates if c.kind == "source-modified"]) == 1

    # 2. Explicit `seek --baseline` snapshots a fresh store without staging any proposals
    fresh = tmp_path / "fresh-store"
    init_store(fresh, in_place=False)
    baselined = json.loads(
        _cli("seek", "--store", str(fresh), "--source", str(src), "--baseline", "--json")
    )
    assert baselined["source_mutated"] is False
    assert baselined["staged_proposals"] == []
    assert GardenerRuntime(fresh).list_proposals() == []

    # Subsequent seek against same untouched source sees 0 source candidates
    clean = seek_context(fresh, sources=[src], dry_run=True)
    assert [c for c in clean.candidates if c.kind in {"source-new", "source-modified"}] == []

    # Calling baseline_sources directly also works cleanly
    direct = baseline_sources(fresh, [src])
    assert direct.source_mutated is False


def test_curate_run_output_file_dedup_cursor_advance_and_skipped_fingerprints(
    tmp_path: Path,
) -> None:
    store = tmp_path / "store"
    src = tmp_path / "docs"
    init_store(store, in_place=False)
    src.mkdir()
    (src / "a.md").write_text("# Alpha\n\nUseful architecture note.\n", encoding="utf-8")
    (src / "b.md").write_text("# Beta\n\nMinor scratch note.\n", encoding="utf-8")

    # Codex preset must use read-only sandbox, skip-git-repo-check, ephemeral, and {output_file}
    codex_tpl = CURATOR_PRESETS["codex"]["command_template"]
    assert "--sandbox" in codex_tpl and "read-only" in codex_tpl
    assert "--skip-git-repo-check" in codex_tpl
    assert "--ephemeral" in codex_tpl
    assert "{output_file}" in codex_tpl

    # Stub agent writes JSON to {output_file} while emitting noisy progress logs to stdout
    stub = tmp_path / "agent_out_file.py"
    stub.write_text(
        (
            "import json, pathlib, sys\n"
            "out_path = pathlib.Path(sys.argv[1])\n"
            "pkt = json.loads(sys.stdin.read())\n"
            "items = {i['candidate']['title']: i for i in pkt['items']}\n"
            "a = items['Alpha']['candidate']\n"
            "b = items['Beta']['candidate']\n"
            "payload = {\n"
            "  'submissions': [{\n"
            "    'specialist': 'harvest',\n"
            "    'target_relpath': 'pages/alpha.md',\n"
            "    'action': 'create',\n"
            "    'title': 'Alpha',\n"
            "    'content': '# Alpha\\n\\nSynthesized note.\\n',\n"
            "    'evidence_roots': a['evidence_roots'],\n"
            "    'fingerprint': a['fingerprint'],\n"
            "  }],\n"
            "  'skipped_fingerprints': [b['fingerprint']],\n"
            "}\n"
            "out_path.write_text(json.dumps(payload), encoding='utf-8')\n"
            "print('Codex progress logs on stdout that are NOT JSON!')\n"
        ),
        encoding="utf-8",
    )

    packet = build_curate_packet(store, sources=[src], domain="work", stage_evidence=True)
    assert len(packet.items) == 2

    res = run_curator_command(
        store,
        packet,
        command=[sys.executable, str(stub), "{output_file}"],
        validate=True,
    )
    assert len(res.validated_proposals) == 1

    # Next curate packet MUST skip both Alpha (staged) and Beta (acknowledged skipped_fingerprints)!
    packet2 = build_curate_packet(store, sources=[src], domain="work")
    assert packet2.items == []

    # And `parse_curate_batch` handles unfenced JSON embedded inside prose cleanly
    prose = (
        "Sure! Here is the batch:\n"
        '{"submissions": [], "skipped_fingerprints": ["abc"]}\n'
        "Let me know if you need more."
    )
    parsed = parse_curate_batch(prose)
    assert parsed.skipped_fingerprints == ["abc"]


def test_curate_persists_acknowledged_hygiene_skips_until_doc_changes(tmp_path: Path) -> None:
    from stonechisel.gardener import apply_curate_batch
    from stonechisel.models import Compartment, CurateBatch, OKFMetadata
    from stonechisel.store import write_okf_document

    store = tmp_path / "store"
    init_store(store, in_place=False)
    doc = store / "pages" / "map.md"
    write_okf_document(
        doc,
        OKFMetadata(id="map-1", title="Map", compartment=Compartment.WORK),
        "# Map\n\nSee [external](../other-repo/README.md).\n",
    )

    pkt1 = build_curate_packet(store, sources=[], domain="work", max_items=5)
    assert len(pkt1.items) == 1
    fp = pkt1.items[0].candidate.fingerprint
    assert pkt1.items[0].candidate.kind == "broken-ref"

    # Intelligent curator acknowledges this cross-repo link needs no edit
    apply_curate_batch(store, CurateBatch(skipped_fingerprints=[fp]), packet=pkt1)

    # Next packet MUST skip the acknowledged hygiene fingerprint
    pkt2 = build_curate_packet(store, sources=[], domain="work", max_items=5)
    assert pkt2.items == []

    # Editing the document changes its revision_sha256 -> fingerprint changes -> re-enters queue!
    write_okf_document(
        doc,
        OKFMetadata(id="map-1", title="Map", compartment=Compartment.WORK),
        "# Map\n\nSee [external](../other-repo/README.md) and [also](../third/README.md).\n",
    )
    pkt3 = build_curate_packet(store, sources=[], domain="work", max_items=5)
    assert len(pkt3.items) == 1
    assert pkt3.items[0].candidate.fingerprint != fp

