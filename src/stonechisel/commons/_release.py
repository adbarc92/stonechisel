"""Clean-room export and publication of Common Context Packs."""

from __future__ import annotations

import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

from stonechisel.models import (
    CalibrationAttestation,
    CalibrationTrial,
    Compartment,
    OKFMetadata,
    QidAttribute,
    QidFingerprint,
)
from stonechisel.privacy import (
    CommonsError,
    _append_qid_ledger_locked,
    compute_qid_risk,
    exclusive_directory,
    load_qid_ledger,
    scrub_text,
)
from stonechisel.store import load_all_objects, render_okf_document

from ._integrity import (
    CALIBRATION,
    PCC,
    Files,
    PublisherKeypair,
    canonical,
    component,
    content,
    digest,
    hashes,
    merkle,
    sign,
)
from ._policy import Manifest, attest, calibrate, page_has_injection, pages

_DUMPER = getattr(yaml, "CSafeDumper", yaml.SafeDumper)


@dataclass(frozen=True)
class StagedPack:
    pack_id: str
    version: str
    tag: str
    files: Files
    qid_fingerprint: QidFingerprint
    calibration: CalibrationAttestation
    max_bytes: int
    turn0_broadcast: str


def stage_pack(
    store_root: Path,
    *,
    pack_id: str,
    version: str,
    tag: str,
    qid_attributes: Sequence[QidAttribute],
    trials: Sequence[CalibrationTrial],
    max_bytes: int = 65536,
    min_trials: int = 10,
) -> StagedPack:
    component(pack_id)
    component(version)
    files: Files = {}
    names: set[str] = set()
    for obj in load_all_objects(store_root):
        meta = obj.metadata
        if (
            obj.relpath.casefold().startswith(("imports/", "releases/"))
            or not meta.published
            or meta.compartment != Compartment.WORK
            or tag not in meta.tags
        ):
            continue
        if page_has_injection(meta, obj.body):
            raise CommonsError("ASI06 injection in selected page")
        name = "pages/" + component(Path(obj.relpath).with_suffix(".md").name)
        if name.casefold() in names:
            raise CommonsError("Duplicate page filename")
        names.add(name.casefold())
        # Project only public frontmatter. Source paths, anchors and arbitrary extensions
        # can disclose the private store even when the body itself is clean.
        public = OKFMetadata(
            id=scrub_text(meta.id),
            title=scrub_text(meta.title),
            type=scrub_text(meta.type),
            trust=meta.trust,
            compartment=meta.compartment,
            published=True,
            license=meta.license,
            tags=[tag],
        )
        files[name] = render_okf_document(public, scrub_text(obj.body)).encode()
    if not files:
        raise CommonsError("No published work pages matched this tag")
    index = [f"# {pack_id}", "", *(f"- [{name}]({name})" for name in sorted(files))]
    files["index.md"] = ("\n".join(index) + "\n").encode()
    root = merkle(hashes(files))
    score, _ = compute_qid_risk(qid_attributes)
    fingerprint = QidFingerprint(
        pack_id=pack_id,
        pack_sha256=root,
        publisher_key_id="",
        attributes=[a.model_copy() for a in qid_attributes],
        solo_risk_score=score,
    )
    config_path = store_root / ".stonechisel.toml"
    config = tomllib.loads(config_path.read_text("utf-8")) if config_path.is_file() else {}
    return StagedPack(
        pack_id,
        version,
        tag,
        files,
        fingerprint,
        calibrate(root, trials, min_trials).model_copy(deep=True),
        max_bytes,
        config.get("turn0_broadcast", "disabled_silent"),
    )


def seal(
    files: Files,
    manifest: Manifest,
    key: PublisherKeypair,
    calibration: CalibrationAttestation,
    max_bytes: int,
) -> None:
    """Create fresh receipts from the payload, including on a change of publisher."""
    manifest.publisher_key_id = key.key_id
    fingerprint = manifest.qid_fingerprint
    fingerprint.publisher_key_id = key.key_id
    fingerprint.parent_pack_sha256 = manifest.parent_pack_sha256
    files["manifest.yaml"] = yaml.dump(manifest.model_dump(mode="json"), Dumper=_DUMPER).encode()
    pcc = attest(files, manifest, max_bytes)
    if not pcc.passed:
        failed = [name for name, ok in pcc.predicates.items() if not ok]
        raise CommonsError(f"Failed PCC predicates {failed}")
    bound = calibrate(pcc.pack_sha256, calibration.trials, calibration.min_trials)
    files[PCC] = canonical(pcc.model_dump())
    files[CALIBRATION] = canonical(bound.model_dump())
    sign(files, manifest, key)


def materialize(
    destination: Path,
    files: Files,
    *,
    store: Path | None = None,
    fingerprint: QidFingerprint | None = None,
    threshold: float = 4.0,
) -> Path:
    """Expose only a complete pack. Never overlay an existing release or its history."""
    parent = destination.parent
    if store is not None and (parent != store / "releases" or fingerprint is None):
        raise CommonsError("Invalid ledger destination or fingerprint")
    with exclusive_directory(parent), TemporaryDirectory(dir=parent) as tmp:
        if destination.exists() or destination.is_symlink() or destination.is_junction():
            raise CommonsError("Pack destination already exists")
        pending = Path(tmp) / "pack"
        for name, data in files.items():
            path = pending / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        if store is not None and fingerprint is not None:
            _append_qid_ledger_locked(store, fingerprint, threshold)
        pending.rename(destination)
    return destination


def publish_pack(
    store_root: Path,
    staged: StagedPack,
    *,
    publisher_keypair: PublisherKeypair,
    qid_threshold: float = 4.0,
    enforce_cumulative_self_ledger: bool = True,
    require_calibration: bool = True,
) -> Path:
    if enforce_cumulative_self_ledger:
        load_qid_ledger(store_root)
    files = content(staged.files)
    root = merkle(hashes(files))
    fingerprint = staged.qid_fingerprint.model_copy(deep=True)
    score, _ = compute_qid_risk(fingerprint.attributes)
    if not score <= qid_threshold:
        raise CommonsError(f"Solo QID risk {score} exceeds {qid_threshold}")
    calibration = staged.calibration
    if (
        root != fingerprint.pack_sha256
        or fingerprint.pack_id != staged.pack_id
        or fingerprint.solo_risk_score != score
        or calibration != calibrate(root, calibration.trials, calibration.min_trials)
    ):
        raise CommonsError("Staged content or receipts have changed")
    if require_calibration and calibration.status != "admitted":
        raise CommonsError(f"Calibration {calibration.status}")
    licenses = {meta.license or "NOASSERTION" for meta, _ in pages(files).values()}
    manifest = Manifest(
        pack_id=component(staged.pack_id),
        version=component(staged.version),
        title=staged.pack_id,
        scope=staged.tag,
        license=licenses.pop() if len(licenses) == 1 else "SEE PAGE LICENSES",
        publisher_key_id=publisher_keypair.key_id,
        qid_fingerprint=fingerprint,
        turn0_broadcast=staged.turn0_broadcast,
    )
    files["provenance.jsonl"] = b"".join(
        canonical({"page": name, "sha256": digest(files[name])}) + b"\n"
        for name in sorted(files)
        if name.startswith("pages/")
    )
    files["dependencies.lock"] = canonical(manifest.dependencies)
    files["LICENSE"] = (manifest.license + "\n").encode()
    seal(files, manifest, publisher_keypair, calibration, staged.max_bytes)
    destination = store_root / "releases" / f"{manifest.pack_id}@{manifest.version}"
    return materialize(
        destination,
        files,
        store=store_root if enforce_cumulative_self_ledger else None,
        fingerprint=fingerprint,
        threshold=qid_threshold,
    )
