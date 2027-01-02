"""Shared read-only health report for the CLI and offline workbench."""

from __future__ import annotations

import json
import tomllib
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import cast

from stonechisel.commons import QidLedgerCorruptError, find_pcc_check_binary
from stonechisel.models import KnowledgeObject, StoreStatusReport
from stonechisel.privacy import compute_qid_risk, load_qid_ledger
from stonechisel.store import load_all_objects_resilient, resolve_layout


def collect_store_status(
    path: Path, objs: Sequence[KnowledgeObject] | None = None
) -> StoreStatusReport:
    layout = resolve_layout(path)
    cfg: dict[str, object] = {}
    if layout.config_path.is_file():
        try:
            cfg = tomllib.loads(layout.config_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            cfg = {}
    if objs is None:
        objs, _ = load_all_objects_resilient(layout.root)
    comp_counts = dict(sorted(Counter(o.metadata.compartment.value for o in objs).items()))

    proposals_dir = layout.root / "proposals"
    pending = 0
    if proposals_dir.is_dir() and not proposals_dir.is_symlink():
        for pf in proposals_dir.glob("*.json"):
            if pf.is_file() and not pf.is_symlink():
                try:
                    data = json.loads(pf.read_text(encoding="utf-8"))
                    if not isinstance(data, dict) or data.get("state") in {
                        "proposed",
                        "quarantined",
                        "validated",
                    }:
                        pending += 1
                except (OSError, ValueError):
                    pending += 1

    imports_dir = layout.root / "imports"
    mounted: list[str] = []
    if imports_dir.is_dir() and not imports_dir.is_symlink():
        mounted = sorted(
            p.name
            for p in imports_dir.iterdir()
            if "@" in p.name and p.is_dir() and not p.is_symlink()
        )

    ledger_entries = 0
    ledger_score = 0.0
    ledger_ok = True
    try:
        entries = load_qid_ledger(layout.root)
        ledger_entries = len(entries)
        if entries:
            ledger_score, _ = compute_qid_risk([a for e in entries for a in e.attributes])
    except QidLedgerCorruptError:
        ledger_ok = False

    lean_bin = find_pcc_check_binary()
    return StoreStatusReport(
        root=str(layout.root),
        in_place=layout.in_place,
        turn0_broadcast=str(cfg.get("turn0_broadcast", "disabled_silent")),
        qid_threshold=float(cast(int | float | str, cfg.get("qid_threshold", 4.0))),
        total_docs=len(objs),
        compartment_counts=comp_counts,
        pending_proposals=pending,
        mounted_packs=mounted,
        qid_ledger_entries=ledger_entries,
        qid_ledger_score=ledger_score,
        qid_ledger_ok=ledger_ok,
        lean_pcc_available=lean_bin is not None,
        lean_pcc_path=str(lean_bin) if lean_bin is not None else None,
    )
