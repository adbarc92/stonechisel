"""Offline verification, clean forks, and consumer-side composition."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml
from cryptography.exceptions import InvalidSignature

from stonechisel.models import (
    CalibrationAttestation,
    Compartment,
    PccAttestation,
    QidAttribute,
    TrustState,
    VerificationReport,
)
from stonechisel.privacy import CommonsError, compute_qid_risk, exclusive_directory
from stonechisel.store import load_all_objects, render_okf_document

from ._integrity import (
    ATTESTATIONS,
    CALIBRATION,
    PCC,
    Files,
    PublisherKeypair,
    authenticate,
    canonical,
    component,
    digest,
    snapshot,
)
from ._lean import verify_calibration_with_lean
from ._policy import Manifest, attest, calibrate, pages
from ._release import materialize, seal

_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


@dataclass(frozen=True)
class _Verified:
    files: Files
    manifest: Manifest
    pack_root: str
    calibration: CalibrationAttestation
    pcc: PccAttestation

    @property
    def name(self) -> str:
        return f"{self.manifest.pack_id}@{self.manifest.version}"


def _manifest(data: bytes) -> Manifest:
    manifest = Manifest.model_validate(yaml.load(data, Loader=_LOADER), strict=True)
    component(manifest.pack_id)
    component(manifest.version)
    fp = manifest.qid_fingerprint
    score, _ = compute_qid_risk(fp.attributes)
    if (
        manifest.schema_version != "stonechisel.pack.v1"
        or fp.pack_id != manifest.pack_id
        or fp.publisher_key_id != manifest.publisher_key_id
        or fp.parent_pack_sha256 != manifest.parent_pack_sha256
        or fp.solo_risk_score != score
        or "attributes" not in fp.model_fields_set
    ):
        raise CommonsError("Invalid manifest or QID fingerprint")
    return manifest


def _evidence(report: VerificationReport) -> VerificationReport:
    report.evidence_sha256 = digest(canonical(report.evidence))
    return report


def _inspect(
    directory: Path, threshold: float, require_calibration: bool, lean_binary: Path | None = None
) -> tuple[VerificationReport, _Verified | None]:
    report = VerificationReport(ok=False, qid_threshold=threshold)
    report.evidence.update(lean_verified=False, lean_detail="Calibration not replayed")
    failure = "integrity"
    try:
        files = snapshot(directory)
        manifest = _manifest(files["manifest.yaml"])
        signed = authenticate(files, manifest)
        report.pack_ids = [manifest.pack_id]
        report.integrity_ok = True
        report.evidence["pack_merkle_root"] = signed.pack_merkle_root
        failure = "qid_fingerprint"
        fp = manifest.qid_fingerprint
        if fp.pack_sha256 != signed.content_merkle_root:
            raise CommonsError("QID fingerprint does not bind this content")
        report.combined_qid_score = fp.solo_risk_score
        report.composition_qid_ok = fp.solo_risk_score <= threshold
        if not report.composition_qid_ok:
            report.violated_policies.append("solo_qid_exceeded")
        failure = "pcc"
        receipt = PccAttestation.model_validate_json(files[PCC], strict=True)
        payload = {k: v for k, v in files.items() if k not in ATTESTATIONS}
        expected = attest(payload, manifest, receipt.max_bytes)
        report.pcc_ok = expected.passed and files[PCC] == canonical(expected.model_dump())
        if not report.pcc_ok:
            report.violated_policies.append(failure)
        failure = "calibration"
        claimed = CalibrationAttestation.model_validate_json(files[CALIBRATION], strict=True)
        replay = calibrate(expected.pack_sha256, claimed.trials, claimed.min_trials)
        report.calibration_status = replay.status
        if files[CALIBRATION] != canonical(replay.model_dump()) or (
            require_calibration and replay.status != "admitted"
        ):
            report.violated_policies.append(failure)
        failure = "lean_pcc_mismatch"
        lean = verify_calibration_with_lean(replay, binary=lean_binary)
        if lean.available and not lean.verified:
            report.violated_policies.append(failure)
        report.evidence.update(
            lean_verified=lean.verified,
            lean_detail=lean.detail,
            predicates=expected.predicates,
            calibration=replay.status,
            qid_fingerprint=fp.model_dump(),
        )
        report.ok = not report.violated_policies
        verified = _Verified(files, manifest, signed.pack_merkle_root, replay, expected)
        return _evidence(report), verified if report.ok else None
    except (OSError, ValueError, TypeError, RecursionError, yaml.YAMLError, InvalidSignature):
        report.violated_policies.append(failure)
        report.evidence["failure"] = failure
        return _evidence(report), None


def verify_pack_offline(
    pack_dir: Path,
    *,
    qid_threshold: float = 4.0,
    require_calibration: bool = True,
    lean_binary: Path | None = None,
) -> VerificationReport:
    return _inspect(pack_dir, qid_threshold, require_calibration, lean_binary)[0]


def fork_pack(
    source_pack_dir: Path,
    *,
    dest_dir: Path,
    new_version: str,
    new_publisher_keypair: PublisherKeypair,
    qid_threshold: float = 4.0,
    require_calibration: bool = True,
) -> Path:
    report, source = _inspect(source_pack_dir, qid_threshold, require_calibration)
    if source is None:
        raise CommonsError(f"Cannot fork invalid pack {report.violated_policies}")
    manifest = source.manifest
    manifest.version = component(new_version)
    manifest.parent_pack_sha256 = source.pack_root
    files = {k: v for k, v in source.files.items() if k not in ATTESTATIONS}
    seal(files, manifest, new_publisher_keypair, source.calibration, source.pcc.max_bytes)
    return materialize(dest_dir, files)


def _mount(consumer: Path, packs: Sequence[_Verified]) -> None:
    local: dict[str, set[str]] = defaultdict(set)
    for obj in load_all_objects(consumer):
        if not obj.relpath.casefold().startswith(("imports/", "releases/")):
            local[obj.metadata.id].add(obj.body.strip())
    imports = consumer / "imports"
    with TemporaryDirectory(dir=imports, prefix=".pending-") as tmp:
        for pack in packs:
            pending = Path(tmp) / pack.name
            (pending / "pages").mkdir(parents=True)
            (pending / "manifest.yaml").write_bytes(pack.files["manifest.yaml"])
            for name, (meta, body) in pages(pack.files).items():
                conflict = any(text != body.strip() for text in local[meta.id])
                meta.trust = TrustState.DISPUTED if conflict else TrustState.EXTERNAL
                meta.compartment = Compartment.COMMONS
                meta.published = False
                meta.mandatory_for = []
                (pending / name).write_bytes(render_okf_document(meta, body).encode())
        for pack in packs:
            (Path(tmp) / pack.name).rename(imports / pack.name)


def compose_and_mount_packs(
    consumer_store: Path,
    pack_dirs: Sequence[Path],
    *,
    qid_threshold: float = 4.0,
    require_calibration: bool = True,
) -> VerificationReport:
    inspected = [_inspect(path, qid_threshold, require_calibration) for path in pack_dirs]
    packs: list[_Verified] = []
    for result, pack in inspected:
        if pack is None:
            return result
        packs.append(pack)
    report = VerificationReport(
        ok=False,
        integrity_ok=True,
        pcc_ok=True,
        qid_threshold=qid_threshold,
        pack_ids=[pack.manifest.pack_id for pack in packs],
        evidence={"pack_roots": sorted(pack.pack_root for pack in packs)},
    )
    if not packs:
        report.violated_policies.append("empty_composition")
        return _evidence(report)
    statuses = {pack.calibration.status for pack in packs}
    if "rejected" in statuses:
        report.calibration_status = "rejected"
    elif statuses == {"admitted"}:
        report.calibration_status = "admitted"
    imports = consumer_store / "imports"
    try:
        with exclusive_directory(imports):
            # Count existing mounts as well, so separate calls cannot bypass composition.
            attributes: list[QidAttribute] = []
            for path in sorted(imports.iterdir()):
                if path.is_symlink() or path.is_junction():
                    raise CommonsError("Unexpected link in imports")
                if "@" in path.name and path.is_dir():
                    manifest_path = path / "manifest.yaml"
                    if manifest_path.is_symlink() or not manifest_path.is_file():
                        raise CommonsError("Invalid mounted manifest")
                    prior = _manifest(manifest_path.read_bytes())
                    attributes.extend(prior.qid_fingerprint.attributes)
            for pack in packs:
                attributes.extend(pack.manifest.qid_fingerprint.attributes)
            score, facts = compute_qid_risk(attributes)
            report.combined_qid_score = score
            report.composition_qid_ok = score <= qid_threshold
            report.evidence["combined_attributes"] = [a.model_dump() for a in facts]
            if not report.composition_qid_ok:
                report.violated_policies.append("cumulative_qid_composition_exceeded")
            elif len({p.name.casefold() for p in packs}) != len(packs) or any(
                (imports / p.name).exists() or (imports / p.name).is_symlink() for p in packs
            ):
                report.violated_policies.append("duplicate_mount")
            else:
                _mount(consumer_store, packs)
                report.ok = True
    except (OSError, ValueError, TypeError, RecursionError, yaml.YAMLError):
        report.violated_policies.append("mount_failed")
    return _evidence(report)
