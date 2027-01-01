"""Frozen Red Acceptance Oracle — Lane A: OKF v0.3 Store, Day-1 In-Place Mode & Per-Domain Isolation."""

from __future__ import annotations

from pathlib import Path

from stonechisel.models import Compartment, OKFMetadata, TrustState
from stonechisel.store import (
    DomainIndexManager,
    init_store,
    load_all_objects,
    parse_okf_document,
    render_okf_document,
    write_okf_document,
)


def test_init_store_full_and_inplace_modes(tmp_path: Path) -> None:
    # Full sovereign store mode
    vault = tmp_path / "garden"
    layout = init_store(vault, in_place=False)
    for sub in (
        "evidence",
        "pages",
        "decisions",
        "policies",
        "proposals",
        "imports",
        "releases",
        ".local",
    ):
        assert (vault / sub).is_dir(), f"Missing canonical dir {sub}"
    assert (vault / "index.md").is_file()
    assert (vault / ".stonechisel.toml").is_file()
    assert layout.local_dir == vault / ".local"

    # Zero-migration Day-1 in-place mode on an existing repo
    repo = tmp_path / "existing-repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Existing Repo\n\nAuth uses Ed25519.\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "guide.md").write_text(
        "# Deployment Guide\n\nDeploy via containers.\n", encoding="utf-8"
    )
    inplace = init_store(repo, in_place=True)
    assert (repo / ".stonechisel.toml").is_file()
    assert inplace.local_dir.is_dir()
    # Must NOT clutter an existing repo with unsolicited pages/ or proposals/ directories
    assert not (repo / "evidence").exists()
    objs = load_all_objects(repo)
    relpaths = {o.relpath for o in objs}
    assert "README.md" in relpaths
    assert "docs/guide.md" in relpaths


def test_okf_frontmatter_roundtrip_preserves_extensions(tmp_path: Path) -> None:
    meta = OKFMetadata(
        id="page-auth-01",
        type="decision",
        title="Use Ed25519 for Pack Signatures",
        sources=["evidence/rfc8032.md"],
        trust=TrustState.HUMAN_REVIEWED,
        verified="2027-01-01",
        stale_after="2027-07-01",
        compartment=Compartment.WORK,
        venture="core",
        published=True,
        license="MIT",
        custom_extension_field="preserved-value",  # type: ignore[call-arg]
    )
    rendered = render_okf_document(meta, "# Auth\n\nEd25519 is mandatory.\n")
    parsed_meta, parsed_body = parse_okf_document(rendered, fallback_id="fallback")
    assert parsed_meta.id == "page-auth-01"
    assert parsed_meta.trust == TrustState.HUMAN_REVIEWED
    assert parsed_meta.compartment == Compartment.WORK
    assert (
        parsed_meta.model_extra
        and parsed_meta.model_extra["custom_extension_field"] == "preserved-value"
    )
    assert "Ed25519 is mandatory." in parsed_body


def test_physical_per_domain_index_isolation_zero_idf_leakage(tmp_path: Path) -> None:
    """Release-blocking non-interference test: mutating the entire private corpus MUST produce
    bit-for-bit identical search scores, ordering, and handles for work/commons queries."""
    store = tmp_path / "isolated-store"
    init_store(store, in_place=False)

    # Seed 3 clean work documents
    for i, text in enumerate(
        [
            "Deterministic caching pipeline using sqlite wal mode and atomic checkpoints.",
            "Caching invalidation strategy for sqlite read replicas and checkpoints.",
            "General deployment checklist for stateless worker containers.",
        ],
        start=1,
    ):
        write_okf_document(
            store / "pages" / f"work_{i}.md",
            OKFMetadata(
                id=f"work-{i}",
                title=f"Work Doc {i}",
                compartment=Compartment.WORK,
                venture="alpha",
                published=True,
            ),
            text,
        )

    mgr = DomainIndexManager(store)
    mgr.sync()
    baseline = mgr.search("sqlite caching checkpoints", domain="work", limit=10)
    assert len(baseline) >= 2

    # Confirm physically separate SQLite database files per visibility domain
    work_db = mgr.db_path_for("work")
    private_db = mgr.db_path_for("personal")
    assert work_db != private_db
    assert work_db.is_file()

    # Flood the personal/private domain with 40 heavy documents repeating the exact query terms
    for j in range(40):
        write_okf_document(
            store / "pages" / f"private_{j}.md",
            OKFMetadata(
                id=f"priv-{j}",
                title=f"Private Diary {j}",
                compartment=Compartment.PERSONAL,
                venture="private",
                published=False,
            ),
            "sqlite sqlite sqlite caching checkpoints secret medical diary entry " * 5,
        )

    mgr.sync()
    after = mgr.search("sqlite caching checkpoints", domain="work", limit=10)
    assert private_db.is_file()

    # Bit-for-bit identical handles, revision hashes, and BM25 scores — ZERO IDF side-channel!
    assert [(r.handle, r.revision_sha256, r.score) for r in after] == [
        (r.handle, r.revision_sha256, r.score) for r in baseline
    ]
