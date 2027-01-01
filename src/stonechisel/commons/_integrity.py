"""Canonical file snapshots, path-bound Merkle commitments and Ed25519 envelopes."""

from __future__ import annotations

import json
import re
from base64 import b64decode, b64encode
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from stonechisel.models import IntegrityAttestation, PackManifest
from stonechisel.privacy import CommonsError

INTEGRITY = "attestations/integrity.json"
CALIBRATION = "attestations/calibration.json"
PCC = "attestations/pcc.json"
REQUIRED = {"index.md", "manifest.yaml", "dependencies.lock", "LICENSE", "provenance.jsonl"}
ATTESTATIONS = {INTEGRITY, CALIBRATION, PCC}
type Files = dict[str, bytes]


def canonical(data: object) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def component(name: str) -> str:
    """Use one portable filename component, including on case-insensitive filesystems."""
    if (
        not re.fullmatch(r"[\w-][\w.+ -]*", name)
        or name.endswith((".", " "))
        or re.fullmatch(r"con|prn|aux|nul|(?:com|lpt)\d", name.split(".")[0].strip(), re.I)
    ):
        raise CommonsError("Invalid pack path component")
    return name


def snapshot(directory: Path) -> Files:
    """Consume a closed set of regular files once, including for later forks and mounts."""
    files: Files = {}
    for prefix in ("", "pages/", "attestations/"):
        folder = directory / prefix
        if folder.is_symlink() or folder.is_junction() or not folder.is_dir():
            raise CommonsError("Invalid pack directory")
        for child in folder.iterdir():
            name = prefix + component(child.name)
            if name in ("pages", "attestations"):
                continue
            if not (name in REQUIRED | ATTESTATIONS or prefix == "pages/" and name.endswith(".md")):
                raise CommonsError("Unexpected pack entry")
            if child.is_symlink() or not child.is_file():
                raise CommonsError("Unexpected pack link or non-file")
            files[name] = child.read_bytes()
    if not files.keys() >= REQUIRED | ATTESTATIONS or len(set(map(str.casefold, files))) != len(
        files
    ):
        raise CommonsError("Missing or ambiguous pack files")
    return files


def merkle(hashes: dict[str, str]) -> str:
    """Domain-separate leaves and branches. Duplicate the last node at odd widths."""
    nodes = [sha256(b"\x00" + canonical(pair)).digest() for pair in sorted(hashes.items())]
    while len(nodes) > 1:
        if len(nodes) % 2:
            nodes.append(nodes[-1])
        nodes = [
            sha256(b"\x01" + nodes[i] + nodes[i + 1]).digest() for i in range(0, len(nodes), 2)
        ]
    return nodes[0].hex()


def hashes(files: Files) -> dict[str, str]:
    return {path: digest(data) for path, data in files.items() if path != INTEGRITY}


def content(files: Files) -> Files:
    return {k: v for k, v in files.items() if k == "index.md" or k.startswith("pages/")}


def payload_root(files: Files) -> str:
    # The receipts bind the unsigned payload, including the versioned manifest.
    # The signed outer root then commits to both receipts without a hash cycle.
    return merkle(hashes({k: v for k, v in files.items() if k not in ATTESTATIONS}))


@dataclass(frozen=True)
class PublisherKeypair:
    private_key: Ed25519PrivateKey = field(repr=False)

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.private_key.public_key()

    @property
    def key_id(self) -> str:
        return digest(self.public_key.public_bytes_raw())


def generate_publisher_keypair() -> PublisherKeypair:
    return PublisherKeypair(Ed25519PrivateKey.generate())


def _envelope(files: Files, manifest: PackManifest, public_key: bytes) -> IntegrityAttestation:
    file_hashes = hashes(files)
    return IntegrityAttestation(
        pack_id=manifest.pack_id,
        version=manifest.version,
        publisher_public_key_b64=b64encode(public_key).decode(),
        publisher_key_id=digest(public_key),
        parent_pack_sha256=manifest.parent_pack_sha256,
        content_merkle_root=merkle({k: file_hashes[k] for k in content(files)}),
        pack_merkle_root=merkle(file_hashes),
        file_hashes=file_hashes,
        signature_b64="",
    )


def sign(files: Files, manifest: PackManifest, key: PublisherKeypair) -> None:
    envelope = _envelope(files, manifest, key.public_key.public_bytes_raw())
    signature = key.private_key.sign(canonical(envelope.model_dump()))
    envelope.signature_b64 = b64encode(signature).decode()
    files[INTEGRITY] = canonical(envelope.model_dump())


def authenticate(files: Files, manifest: PackManifest) -> IntegrityAttestation:
    signed = IntegrityAttestation.model_validate_json(files[INTEGRITY], strict=True)
    public = b64decode(signed.publisher_public_key_b64, validate=True)
    expected = _envelope(files, manifest, public)
    Ed25519PublicKey.from_public_bytes(public).verify(
        b64decode(signed.signature_b64, validate=True), canonical(expected.model_dump())
    )
    expected.signature_b64 = signed.signature_b64
    if signed != expected or manifest.publisher_key_id != signed.publisher_key_id:
        raise CommonsError("Integrity envelope mismatch")
    return signed
