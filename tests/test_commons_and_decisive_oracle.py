"""Frozen Red Acceptance Oracle — Lane E: SafePull Export, Cumulative QID, PCC/Calibration & THE DECISIVE PRODUCT TEST."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from stonechisel.commons import (
    CommonsError,
    QidLedgerCorruptError,
    compose_and_mount_packs,
    fork_pack,
    generate_publisher_keypair,
    publish_pack,
    stage_pack,
    verify_pack_offline,
)
from stonechisel.models import (
    CalibrationTrial,
    Compartment,
    OKFMetadata,
    QidAttribute,
    TrustState,
)
from stonechisel.store import init_store, load_all_objects, write_okf_document


def _winning_trials(n: int = 12) -> list[CalibrationTrial]:
    return [
        CalibrationTrial(
            task_id=f"task-{i:03d}",
            outcome="win",
            harm=False,
            evidence_sha256=f"{i:064x}",
        )
        for i in range(1, n + 1)
    ]


def test_decisive_product_test_cross_release_fork_qid_composition_rejected(
    tmp_path: Path,
) -> None:
    """THE DECISIVE PRODUCT TEST (L0 Spec §0):
    1. Release two individually acceptable packs (Pack A & Pack B) whose combined quasi-identifiers
       disclose a protected identity.
    2. Fork Pack A under a DIFFERENT publisher key (Pack A').
    3. Compose Pack A' + Pack B into a consumer store.
    4. Stone Chisel MUST reject unsafe composition, name the violated QID policy/threshold,
       and emit independently checkable evidence of the rejection."""
    owner_store = tmp_path / "owner-store"
    init_store(owner_store, in_place=False)

    # Seed two work pages that are individually scrubbed/safe but jointly identifying
    write_okf_document(
        owner_store / "pages" / "pack_a_note.md",
        OKFMetadata(
            id="note-a",
            title="Distributed Systems Notes",
            compartment=Compartment.WORK,
            trust=TrustState.HUMAN_REVIEWED,
            published=True,
            license="MIT",
            tags=["pack-a"],
        ),
        (
            "# Systems Notes\n\n"
            "Written by a Staff Distributed Systems Architect based in Reykjavik.\n"
            "Internal email alice@private.corp and path C:\\Users\\alice\\secrets.txt must be scrubbed.\n"
        ),
    )
    write_okf_document(
        owner_store / "pages" / "pack_b_note.md",
        OKFMetadata(
            id="note-b",
            title="Compiler Engineering Notes",
            compartment=Compartment.WORK,
            trust=TrustState.HUMAN_REVIEWED,
            published=True,
            license="MIT",
            tags=["pack-b"],
        ),
        (
            "# Compiler Notes\n\n"
            "Maintaining a 14-year tenure on Lean4 + Zig microkernel verification stack.\n"
        ),
    )

    pub_key_1 = generate_publisher_keypair()
    pub_key_2 = generate_publisher_keypair()

    # Each pack individually stays below solo QID threshold (e.g. solo_risk <= 3.0, threshold = 4.0)
    qid_a = [
        QidAttribute(category="role", value="staff-distributed-architect", weight=1.5),
        QidAttribute(category="region", value="reykjavik", weight=1.5),
    ]
    qid_b = [
        QidAttribute(category="tenure", value="14-years", weight=1.5),
        QidAttribute(category="stack", value="lean4-zig-microkernel", weight=1.5),
    ]

    staged_a = stage_pack(
        owner_store,
        pack_id="systems-pack",
        version="0.1.0",
        tag="pack-a",
        qid_attributes=qid_a,
        trials=_winning_trials(12),
    )
    pack_a_dir = publish_pack(
        owner_store,
        staged_a,
        publisher_keypair=pub_key_1,
        qid_threshold=4.0,
        enforce_cumulative_self_ledger=False,  # simulate separate release / third-party composition
    )

    # Verify scrubbing & zero private Git ancestry on Pack A
    published_text = (pack_a_dir / "pages" / "pack_a_note.md").read_text(encoding="utf-8")
    assert "alice@private.corp" not in published_text
    assert "C:\\Users\\alice" not in published_text
    assert not (pack_a_dir / ".git").exists()

    # Standalone offline verification of Pack A passes cleanly
    ver_a = verify_pack_offline(pack_a_dir, qid_threshold=4.0)
    assert ver_a.ok
    assert ver_a.integrity_ok
    assert ver_a.pcc_ok
    assert ver_a.calibration_status == "admitted"

    # Publish Pack B independently (also individually safe!)
    staged_b = stage_pack(
        owner_store,
        pack_id="compiler-pack",
        version="0.1.0",
        tag="pack-b",
        qid_attributes=qid_b,
        trials=_winning_trials(12),
    )
    pack_b_dir = publish_pack(
        owner_store,
        staged_b,
        publisher_keypair=pub_key_1,
        qid_threshold=4.0,
        enforce_cumulative_self_ledger=False,
    )
    ver_b = verify_pack_offline(pack_b_dir, qid_threshold=4.0)
    assert ver_b.ok

    # FORK Pack A under a brand-new publisher key (pub_key_2)
    forked_a_dir = fork_pack(
        pack_a_dir,
        dest_dir=tmp_path / "forked-systems-pack@0.1.1",
        new_version="0.1.1",
        new_publisher_keypair=pub_key_2,
    )
    ver_fork = verify_pack_offline(forked_a_dir, qid_threshold=4.0)
    assert ver_fork.ok

    # COMPOSE Forked Pack A' + Pack B into a consumer store -> MUST REJECT unsafe QID composition!
    consumer_store = tmp_path / "consumer-store"
    init_store(consumer_store, in_place=False)
    comp_report = compose_and_mount_packs(
        consumer_store,
        [forked_a_dir, pack_b_dir],
        qid_threshold=4.0,
    )
    assert not comp_report.ok
    assert not comp_report.composition_qid_ok
    assert comp_report.combined_qid_score > 4.0
    assert any("qid" in p.lower() for p in comp_report.violated_policies)
    assert comp_report.evidence_sha256 and len(comp_report.evidence_sha256) == 64
    assert comp_report.evidence.get("combined_attributes")
    # Consumer imports/ MUST remain clean (nothing mounted on rejected composition!)
    assert list((consumer_store / "imports").iterdir()) == []


def test_calibration_rejects_zero_test_cases_and_corrupt_qid_ledger_fails_closed(
    tmp_path: Path,
) -> None:
    store = tmp_path / "strict-store"
    init_store(store, in_place=False)
    write_okf_document(
        store / "pages" / "guide.md",
        OKFMetadata(
            id="g1",
            title="Guide",
            compartment=Compartment.WORK,
            published=True,
            license="MIT",
            tags=["g"],
        ),
        "# Guide\n\nClean content.\n",
    )
    kp = generate_publisher_keypair()

    # 1. Zero test cases (kbtransfer vulnerability) MUST NOT be admitted!
    staged_empty = stage_pack(
        store,
        pack_id="empty-eval-pack",
        version="0.1.0",
        tag="g",
        qid_attributes=[],
        trials=[],
    )
    assert staged_empty.calibration.status == "insufficient_evidence"
    pack_dir = publish_pack(store, staged_empty, publisher_keypair=kp, require_calibration=False)
    ver_strict = verify_pack_offline(pack_dir, require_calibration=True)
    assert not ver_strict.ok
    assert ver_strict.calibration_status == "insufficient_evidence"

    # 2. Tampering with a published file breaks Merkle integrity offline
    (pack_dir / "pages" / "guide.md").write_text("# Tampered\n", encoding="utf-8")
    ver_tampered = verify_pack_offline(pack_dir, require_calibration=False)
    assert not ver_tampered.ok
    assert not ver_tampered.integrity_ok

    # 3. Corrupt cumulative QID ledger MUST fail closed (never silently reset to 0 like agmem!)
    ledger_path = store / "releases" / "qid-ledger.json"
    ledger_path.write_text("{corrupt-json", encoding="utf-8")
    staged_ok = stage_pack(
        store,
        pack_id="next-pack",
        version="0.1.0",
        tag="g",
        qid_attributes=[QidAttribute(category="role", value="engineer", weight=1.0)],
        trials=_winning_trials(12),
    )
    with pytest.raises(QidLedgerCorruptError):
        publish_pack(store, staged_ok, publisher_keypair=kp, qid_threshold=4.0)


def test_mount_downgrades_imported_trust_and_preserves_factual_disputes(tmp_path: Path) -> None:
    pub_store = tmp_path / "pub"
    init_store(pub_store, in_place=False)
    write_okf_document(
        pub_store / "pages" / "fact.md",
        OKFMetadata(
            id="shared-fact-1",
            title="Cache TTL",
            compartment=Compartment.WORK,
            trust=TrustState.HUMAN_REVIEWED,
            published=True,
            license="MIT",
            tags=["cache"],
        ),
        "# Cache TTL\n\nDefault TTL is 300 seconds.\n",
    )
    kp = generate_publisher_keypair()
    staged = stage_pack(
        pub_store,
        pack_id="cache-commons",
        version="0.1.0",
        tag="cache",
        qid_attributes=[],
        trials=_winning_trials(12),
    )
    pack_dir = publish_pack(pub_store, staged, publisher_keypair=kp)

    consumer = tmp_path / "consumer"
    init_store(consumer, in_place=False)
    # Local conflicting assertion with same ID
    write_okf_document(
        consumer / "pages" / "local_fact.md",
        OKFMetadata(
            id="shared-fact-1",
            title="Cache TTL",
            compartment=Compartment.WORK,
            trust=TrustState.HUMAN_REVIEWED,
        ),
        "# Cache TTL\n\nLocal benchmark says TTL must be 60 seconds.\n",
    )

    rep = compose_and_mount_packs(consumer, [pack_dir], qid_threshold=4.0)
    assert rep.ok
    imported = [o for o in load_all_objects(consumer) if o.relpath.startswith("imports/")]
    assert imported, "Expected mounted pack files under imports/"
    # Imported pack pages MUST be trust-downgraded (never retain publisher's human-reviewed!)
    assert all(o.metadata.trust in (TrustState.EXTERNAL, TrustState.DISPUTED) for o in imported)
    # Conflicting claim ID MUST be marked disputed rather than silently overwriting local truth
    assert any(o.metadata.trust == TrustState.DISPUTED for o in imported)
    # Local file remains intact
    assert "60 seconds" in (consumer / "pages" / "local_fact.md").read_text(encoding="utf-8")
    # Ensure CommonsError is exported
    assert issubclass(QidLedgerCorruptError, CommonsError)
