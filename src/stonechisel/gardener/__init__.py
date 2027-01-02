"""Quarantined specialist proposals and per-specialist utility budgets."""

from __future__ import annotations

import posixpath
import re
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from math import fsum, isfinite
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from typing import Literal
from uuid import uuid4

from pydantic import TypeAdapter

from stonechisel.audit import scan_asi06_injection
from stonechisel.models import (
    Compartment,
    OKFMetadata,
    Proposal,
    ProposalState,
    SpecialistRole,
    TrustState,
    UtilityRecord,
)
from stonechisel.store import parse_okf_document, resolve_layout, write_okf_document

if sys.version_info >= (3, 13):
    from ntpath import isreserved as _reserved
else:
    from pathlib import PureWindowsPath

    def _reserved(part: str) -> bool:
        return PureWindowsPath(part).is_reserved()


__all__ = [
    "CURATOR_PRESETS",
    "GardenerRuntime",
    "SpecialistBudgetExceededError",
    "WriteQuarantineError",
    "apply_curate_batch",
    "baseline_sources",
    "build_curate_packet",
    "load_curator_config",
    "run_curator_command",
    "save_curator_config",
    "seek_context",
    "summarize_utility",
]

_HISTORY = TypeAdapter(list[UtilityRecord])
_HISTORY_LOCK = Lock()
_UTILITY_PATH = ".local/gardener-utility.json"
_PROPOSAL_ID = re.compile(r"[0-9a-f]{32}")


def _resulting_trust(action: str) -> TrustState:
    return TrustState.DISPUTED if action == "dispute" else TrustState.MACHINE_CONFIRMED


class WriteQuarantineError(ValueError):
    """A path would violate the gardener's write quarantine."""


class SpecialistBudgetExceededError(RuntimeError):
    """A specialist with negative cumulative utility requested scheduled work."""


@contextmanager
def _atomic_destination(path: Path) -> Iterator[Path]:
    # Isolate even the OKF writer's intermediate file from pre-existing links.
    path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=path.parent) as staging:
        temporary = Path(staging) / "document"
        yield temporary
        temporary.replace(path)


class GardenerRuntime:
    """Keep proposed edits separate from store documents until explicit approval."""

    def __init__(self, root: Path, *, max_derivation_depth: int = 2) -> None:
        self.root = root.absolute()
        self.max_derivation_depth = max_derivation_depth

    def _checked_path(self, relpath: str, *, directory: bool = False) -> Path:
        """Check every existing component, including dangling links and junctions."""
        path = self.root
        if path.is_symlink() or path.is_junction():
            raise WriteQuarantineError(f"Linked store root: {path}")
        parts = relpath.split("/")
        for index, part in enumerate(parts):
            path = path / part
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            expected = stat.S_ISDIR if directory or index < len(parts) - 1 else stat.S_ISREG
            if not expected(info.st_mode) or path.is_junction():
                raise WriteQuarantineError(f"Unsafe store path: {relpath}")
        return path

    def _target(self, relpath: str) -> Path:
        parts = relpath.split("/")
        if (
            len(parts) < 2
            or parts[0] not in {"pages", "decisions"}
            or not relpath.endswith(".md")
            or any(not part or part.startswith(".") or part.endswith((".", " ")) for part in parts)
            or re.search(r'[\\:\x00-\x1f<>"|?*]', relpath)
            or any(_reserved(part) for part in parts)
        ):
            raise WriteQuarantineError(f"Invalid specialist target: {relpath!r}")
        return self._checked_path(relpath)

    def _metadata(self, path: Path) -> OKFMetadata | None:
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        # Match the store's identity for Markdown without explicit frontmatter.
        relpath = path.relative_to(self.root).as_posix()
        fallback = re.sub(r"[^a-zA-Z0-9._-]+", "-", relpath.removesuffix(".md")).strip("-")
        in_place = resolve_layout(self.root).in_place
        default = Compartment.WORK if in_place else Compartment.UNCLASSIFIED
        metadata, _ = parse_okf_document(raw, fallback_id=fallback, default_compartment=default)
        return metadata

    def _proposal_path(self, proposal_id: str) -> Path:
        if not _PROPOSAL_ID.fullmatch(proposal_id):
            raise WriteQuarantineError("Invalid proposal ID")
        return self._checked_path(f"proposals/{proposal_id}.json")

    def _save(self, prop: Proposal) -> Proposal:
        with _atomic_destination(self._proposal_path(prop.proposal_id)) as temp:
            temp.write_text(prop.model_dump_json(indent=2), encoding="utf-8")
        return prop

    def _load(self, proposal_id: str) -> Proposal:
        prop = Proposal.model_validate_json(self._proposal_path(proposal_id).read_bytes())
        if prop.proposal_id != proposal_id or prop.resulting_trust != _resulting_trust(prop.action):
            raise ValueError("Invalid specialist proposal identity or trust")
        return prop

    def list_proposals(self, *, state: ProposalState | None = None) -> list[Proposal]:
        directory = self._checked_path("proposals", directory=True)
        if not directory.exists():
            return []

        items = []
        for path in directory.iterdir():
            if path.suffix != ".json" or not _PROPOSAL_ID.fullmatch(path.stem):
                continue
            if not stat.S_ISREG(path.lstat().st_mode) or path.is_junction():
                continue
            prop = self._load(path.stem)
            if state is None or prop.state == state:
                items.append(prop)
        return sorted(items, key=lambda prop: (prop.created_at, prop.proposal_id))

    def get_proposal(self, proposal_id: str) -> Proposal:
        return self._load(proposal_id)

    def reject_proposal(
        self,
        proposal_id: str,
        *,
        reason: str = "Rejected by reviewer",
        record_utility: bool = False,
    ) -> Proposal:
        prop = self._load(proposal_id)
        if prop.state == ProposalState.APPROVED:
            raise ValueError("Cannot reject an already approved proposal")
        prop.state = ProposalState.REJECTED
        prop.rejection_reason = reason.strip() or "Rejected by reviewer"
        self._save(prop)
        if record_utility:
            self.record_utility(UtilityRecord(specialist=prop.specialist, cost_review=1.0))
        return prop

    def propose(
        self,
        *,
        specialist: SpecialistRole,
        target_relpath: str,
        action: Literal["create", "update", "deprecate", "dispute", "harvest"],
        title: str,
        content: str,
        evidence_roots: list[str],
        compartment: Compartment | None = None,
        derivation_depth: int = 1,
        enforce_budget: bool = False,
    ) -> Proposal:
        if enforce_budget and not self.has_budget(specialist):
            raise SpecialistBudgetExceededError(f"No remaining budget for {specialist}")
        prior = self._metadata(self._target(target_relpath))
        prop = Proposal(
            proposal_id=uuid4().hex,
            specialist=specialist,
            target_relpath=target_relpath,
            action=action,
            state=ProposalState.QUARANTINED,
            title=title,
            content=content,
            evidence_roots=list(dict.fromkeys(evidence_roots)),
            derivation_depth=derivation_depth,
            prior_trust=prior.trust if prior else None,
            compartment=compartment if prior is None else None,
            resulting_trust=_resulting_trust(action),
        )
        return self._save(prop)

    def _rejection_reason(self, prop: Proposal) -> str | None:
        if prop.derivation_depth > self.max_derivation_depth:
            return "Derivation depth exceeds the configured limit"
        if not prop.evidence_roots or any(not root.strip() for root in prop.evidence_roots):
            return "Missing evidence roots"
        for root in prop.evidence_roots:
            path = root.strip().replace("\\", "/").casefold().split("#", 1)[0]
            if "proposals" in path.split("/"):
                return "A proposal cannot serve as evidence"
            if posixpath.normpath(path).lstrip("/") == prop.target_relpath.casefold():
                return "A document cannot cite itself as evidence"
        if scan_asi06_injection(prop.title) or scan_asi06_injection(prop.content):
            return "Untrusted directive override"
        return None

    def validate_proposal(self, proposal_id: str) -> Proposal:
        prop = self._load(proposal_id)
        if prop.state != ProposalState.QUARANTINED:
            return prop
        self._target(prop.target_relpath)
        prop.rejection_reason = self._rejection_reason(prop)
        prop.state = ProposalState.REJECTED if prop.rejection_reason else ProposalState.VALIDATED
        return self._save(prop)

    def approve_proposal(
        self, proposal_id: str, *, approver: str, record_utility: bool = False
    ) -> Proposal:
        prop = self._load(proposal_id)
        if prop.state != ProposalState.VALIDATED:
            raise ValueError("Approval requires a validated proposal")
        if reason := self._rejection_reason(prop):
            raise ValueError(reason)
        target = self._target(prop.target_relpath)
        metadata = self._metadata(target) or OKFMetadata(
            id=uuid4().hex, compartment=prop.compartment or Compartment.UNCLASSIFIED
        )
        metadata.title = prop.title
        metadata.trust = prop.resulting_trust
        metadata.sources = prop.evidence_roots
        metadata.derivation_depth = prop.derivation_depth
        with _atomic_destination(target) as temp:
            write_okf_document(temp, metadata, prop.content)
        prop.state = ProposalState.APPROVED
        self._save(prop)
        if record_utility:
            self.record_utility(
                UtilityRecord(
                    specialist=prop.specialist, value_better_outcomes=1.0, cost_review=0.2
                )
            )
        return prop

    def _history(self) -> list[UtilityRecord]:
        path = self._checked_path(_UTILITY_PATH)
        try:
            return _HISTORY.validate_json(path.read_bytes())
        except FileNotFoundError:
            return []

    def record_utility(self, record: UtilityRecord) -> None:
        if not isfinite(record.net_utility):
            raise ValueError("Utility must be finite")
        with _HISTORY_LOCK:
            history = self._history()
            history.append(record)
            with _atomic_destination(self._checked_path(_UTILITY_PATH)) as temp:
                temp.write_bytes(_HISTORY.dump_json(history, indent=2))

    def has_budget(self, specialist: SpecialistRole) -> bool:
        return fsum(r.net_utility for r in self._history() if r.specialist == specialist) >= 0


# Discovery uses the runtime above, as does the onboarding source walker.
from ._curate import (  # noqa: E402
    CURATOR_PRESETS,
    apply_curate_batch,
    build_curate_packet,
    load_curator_config,
    run_curator_command,
    save_curator_config,
    summarize_utility,
)
from ._seek import baseline_sources, seek_context  # noqa: E402
