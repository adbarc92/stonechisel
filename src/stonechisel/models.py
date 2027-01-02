"""Canonical shared data models and contracts for Stone Chisel.

Owned by the orchestrator (shared contract across all parallel implementation lanes).
"""

from __future__ import annotations

from datetime import date, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class TrustState(StrEnum):
    HUMAN_REVIEWED = "human-reviewed"
    MACHINE_CONFIRMED = "machine-confirmed"
    PROPOSED = "proposed"
    DISPUTED = "disputed"
    EXTERNAL = "external"


class Compartment(StrEnum):
    WORK = "work"
    PERSONAL = "personal"
    FINANCE = "finance"
    LEGAL = "legal"
    HEALTH = "health"
    COMMONS = "commons"
    UNCLASSIFIED = "unclassified"


class ProposalState(StrEnum):
    OBSERVED = "observed"
    PROPOSED = "proposed"
    QUARANTINED = "quarantined"
    VALIDATED = "validated"
    APPROVED = "approved"
    REJECTED = "rejected"
    STALE = "stale"
    DISPUTED = "disputed"
    SUPERSEDED = "superseded"


class SpecialistRole(StrEnum):
    INGEST = "ingest"
    GROW = "grow"
    PRUNE = "prune"
    CHALLENGE = "challenge"
    HARVEST = "harvest"
    VERIFY = "verify"


class CodeAnchor(BaseModel):
    """Links a knowledge page to a live code path and symbol for drift detection."""

    model_config = ConfigDict(extra="allow")

    path: str
    symbol: str | None = None
    sha256_prefix: str | None = None


class OKFMetadata(BaseModel):
    """OKF v0.3 compatible frontmatter with Stone Chisel operational extensions."""

    model_config = ConfigDict(extra="allow")

    id: str
    type: str = "note"
    title: str = ""
    sources: list[str] = Field(default_factory=list)
    trust: TrustState = TrustState.MACHINE_CONFIRMED
    verified: str | None = None
    stale_after: str | None = None
    superseded_by: str | None = None
    compartment: Compartment = Compartment.UNCLASSIFIED
    venture: str = "shared"
    published: bool = False
    license: str | None = None
    code_anchors: list[CodeAnchor] = Field(default_factory=list)
    mandatory_for: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    derivation_depth: int = 0

    @field_validator("id", mode="before")
    @classmethod
    def _coerce_id(cls, value: Any) -> Any:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return str(value)
        return value

    @field_validator("verified", "stale_after", mode="before")
    @classmethod
    def _coerce_iso_date(cls, value: Any) -> Any:
        if isinstance(value, datetime):
            return value.date().isoformat()
        if isinstance(value, date):
            return value.isoformat()
        return value

    @field_validator("sources", "mandatory_for", "tags", mode="before")
    @classmethod
    def _coerce_str_list(cls, value: Any) -> Any:
        if isinstance(value, str):
            stripped = value.strip()
            return [stripped] if stripped else []
        return value


class KnowledgeObject(BaseModel):
    """One parsed OKF Markdown document inside a Stone Chisel store."""

    model_config = ConfigDict(extra="forbid")

    relpath: str
    abs_path: Path | None = None
    metadata: OKFMetadata
    body: str
    revision_sha256: str
    mtime_ns: int = 0
    size_bytes: int = 0


class CheckFinding(BaseModel):
    """Deterministic `stonechisel check` finding."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal[
        "dead-path",
        "broken-link",
        "stale-doc",
        "code-drift",
        "instruction-drift",
        "asi06-injection",
        "schema-error",
        "map-drift",
    ]
    severity: Literal["error", "warning"] = "error"
    file: str
    line: int = 1
    ref: str = ""
    message: str


class CheckReport(BaseModel):
    """Structured output of `stonechisel check`."""

    model_config = ConfigDict(extra="forbid")

    root: str
    today: str
    docs_checked: int
    findings: list[CheckFinding] = Field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not any(f.severity == "error" for f in self.findings)


class HandleEntry(BaseModel):
    """L1 Identify handle — compact, opaque, authorization-checked."""

    model_config = ConfigDict(extra="forbid")

    handle: str
    summary: str
    scope: str
    trust: TrustState
    freshness: str
    revision_sha256: str
    estimated_bytes: int


class InvariantEntry(BaseModel):
    """Out-of-band mandatory invariant compiled outside semantic retrieval."""

    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    body: str
    revision_sha256: str
    bytes_size: int


class RouteResponse(BaseModel):
    """L0 Orient + L1 Identify response from Progressive Clarity `route()`."""

    model_config = ConfigDict(extra="forbid")

    topic_map: list[str] = Field(default_factory=list)
    mandatory_invariants: list[InvariantEntry] = Field(default_factory=list)
    handles: list[HandleEntry] = Field(default_factory=list)
    withheld: dict[str, int] = Field(default_factory=dict)
    bytes_out: int = 0
    error: str | None = None


class ResolvedItem(BaseModel):
    """One L2 slice or L3 full document resolved by opaque handle."""

    model_config = ConfigDict(extra="forbid")

    handle: str
    depth: Literal["slice", "full"]
    content: str
    sources: list[str] = Field(default_factory=list)
    trust: TrustState = TrustState.MACHINE_CONFIRMED
    revision_sha256: str = ""


class PullResponse(BaseModel):
    """L2 Resolve / L3 Inspect response from Progressive Clarity `pull()`."""

    model_config = ConfigDict(extra="forbid")

    items: list[ResolvedItem] = Field(default_factory=list)
    mandatory_invariants: list[InvariantEntry] = Field(default_factory=list)
    refused: list[str] = Field(default_factory=list)
    bytes_out: int = 0
    error: str | None = None


SeekCandidateKind = Literal[
    "source-new", "source-modified", "unreferenced-evidence", "stale-doc",
    "code-drift", "broken-ref", "query-gap",
]


class QueryGapRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str
    domain: str
    miss_count: int = 1
    last_seen: str


class SourceRevision(BaseModel):
    """Identify the bytes scanned under a directory or single-file source."""

    model_config = ConfigDict(extra="forbid")

    origin: str
    relpath: str
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class SeekCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: SeekCandidateKind
    specialist: SpecialistRole
    action: Literal["create", "update", "deprecate", "dispute", "harvest"]
    source_ref: str
    source_revision: SourceRevision | None = None
    target_relpath: str | None = None
    title: str
    summary: str
    fingerprint: str
    evidence_roots: list[str] = Field(default_factory=list)
    asi06_signals: list[str] = Field(default_factory=list)
    proposal_id: str | None = None
    skipped_reason: str | None = None


class SeekReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    store_root: str
    sources_scanned: list[str] = Field(default_factory=list)
    dry_run: bool
    source_mutated: bool = False
    candidates: list[SeekCandidate] = Field(default_factory=list)
    staged_proposals: list[str] = Field(default_factory=list)
    validated_proposals: list[str] = Field(default_factory=list)
    rejected_proposals: list[str] = Field(default_factory=list)
    skipped_duplicates: int = 0
    budget_blocked: int = 0
    warnings: list[str] = Field(default_factory=list)


CuratorProvider = Literal["codex", "claude", "gemini", "ollama", "custom"]


class CuratorConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: CuratorProvider = "codex"
    model: str = "gpt-6.3-astra"
    command: list[str] = Field(default_factory=list)
    domain: str = "work"
    sources: list[str] = Field(default_factory=list)
    include_hygiene: bool = True
    include_evidence: bool = True
    include_gaps: bool = True
    max_items: int = Field(default=10, ge=1, le=100)
    max_context_bytes: int = Field(default=16384, ge=1024)
    enforce_budget: bool = False


class RelatedContextItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    handle: str
    title: str
    excerpt: str
    trust: TrustState
    sources: list[str] = Field(default_factory=list)


class CurateWorkItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate: SeekCandidate
    current_target_excerpt: str | None = None
    source_excerpt: str = ""
    untrusted_evidence: bool = True
    related_context: list[RelatedContextItem] = Field(default_factory=list)


class CuratePacket(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = "stonechisel.curate.packet.v1"
    store_root: str
    domain: str
    created_at: str
    mandatory_invariants: list[InvariantEntry] = Field(default_factory=list)
    items: list[CurateWorkItem] = Field(default_factory=list)
    curator_instructions: str
    submission_schema: dict[str, Any]
    warnings: list[str] = Field(default_factory=list)


class CurateSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid")

    specialist: SpecialistRole = SpecialistRole.GROW
    target_relpath: str
    action: Literal["create", "update", "deprecate", "dispute", "harvest"] = "update"
    title: str
    content: str
    fingerprint: str | None = None
    evidence_roots: list[str] = Field(default_factory=list)
    compartment: Compartment | None = None
    derivation_depth: int = Field(default=1, ge=1, le=4)


class CurateBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    submissions: list[CurateSubmission] = Field(default_factory=list)
    skipped_fingerprints: list[str] = Field(default_factory=list)


class BlockedSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_relpath: str
    title: str
    reason: str


class CurateApplyReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    store_root: str
    submitted_count: int = 0
    staged_proposals: list[str] = Field(default_factory=list)
    validated_proposals: list[str] = Field(default_factory=list)
    rejected_proposals: list[str] = Field(default_factory=list)
    blocked_submissions: list[BlockedSubmission] = Field(default_factory=list)


class SpecialistUtilitySummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    specialist: SpecialistRole
    events: int = 0
    net_utility: float = 0.0
    has_budget: bool = True


class Proposal(BaseModel):
    """Quarantined Gardener Swarm change proposal."""

    model_config = ConfigDict(extra="forbid")

    proposal_id: str
    specialist: SpecialistRole
    target_relpath: str
    action: Literal["create", "update", "deprecate", "dispute", "harvest"]
    state: ProposalState = ProposalState.PROPOSED
    title: str
    content: str
    evidence_roots: list[str] = Field(default_factory=list)
    derivation_depth: int = 1
    prior_trust: TrustState | None = None
    compartment: Compartment | None = None
    resulting_trust: TrustState = TrustState.MACHINE_CONFIRMED
    created_at: str = Field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    rejection_reason: str | None = None


class ProposalDecisionItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposal_id: str
    decision: Literal["approve", "reject", "validate"]
    reason: str | None = None


class ProposalDecisionBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decisions: list[ProposalDecisionItem] = Field(default_factory=list)


class ProposalDecisionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposal_id: str
    decision: Literal["approve", "reject", "validate"]
    ok: bool
    state: str | None = None
    error: str | None = None


class ProposalDecisionReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    store_root: str
    applied: int = 0
    failed: int = 0
    results: list[ProposalDecisionResult] = Field(default_factory=list)


class UtilityRecord(BaseModel):
    """Accountable economic telemetry for one Gardener specialist."""

    model_config = ConfigDict(extra="forbid")

    specialist: SpecialistRole
    value_better_outcomes: float = 0.0
    cost_avoided_retrieval: float = 0.0
    cost_cultivation: float = 0.0
    cost_review: float = 0.0
    loss_harm: float = 0.0

    @property
    def net_utility(self) -> float:
        return (
            self.value_better_outcomes
            + self.cost_avoided_retrieval
            - self.cost_cultivation
            - self.cost_review
            - self.loss_harm
        )


class QidAttribute(BaseModel):
    """One extracted quasi-identifier attribute class and normalized value."""

    model_config = ConfigDict(extra="forbid")

    category: Literal[
        "role",
        "region",
        "tenure",
        "stack",
        "organization",
        "employer",
        "date_narrow",
        "rare_identifier",
        "email_or_handle",
        "path_leak",
    ]
    value: str
    weight: float = Field(ge=0.0, le=10.0, default=1.0)
    subject_token: str = "primary"


class QidFingerprint(BaseModel):
    """Quasi-identifier profile of a staged or published pack."""

    model_config = ConfigDict(extra="forbid")

    pack_id: str
    pack_sha256: str
    publisher_key_id: str
    parent_pack_sha256: str | None = None
    attributes: list[QidAttribute] = Field(default_factory=list)
    solo_risk_score: float = 0.0


class IntegrityAttestation(BaseModel):
    """Cryptographic content & manifest binding (Merkle roots + Ed25519)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "stonechisel.integrity.v1"
    pack_id: str
    version: str
    content_merkle_root: str
    pack_merkle_root: str
    file_hashes: dict[str, str]
    publisher_public_key_b64: str
    publisher_key_id: str
    signature_b64: str
    parent_pack_sha256: str | None = None


class PccAttestation(BaseModel):
    """Machine-checked PCC predicate witness bound to exact pack + policy hashes."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "stonechisel.pcc.v1"
    pack_sha256: str
    policy_hash: str
    max_bytes: int
    actual_bytes: int
    predicates: dict[str, bool]
    lean_verified: bool = False
    kernel_version: str = "pcc-0.1.0"
    passed: bool = False


class CalibrationTrial(BaseModel):
    """One replayable paired counterfactual trial (Arm A baseline vs Arm B treatment)."""

    model_config = ConfigDict(extra="forbid")

    task_id: str
    outcome: Literal["win", "loss", "tie"]
    harm: bool = False
    evidence_sha256: str


class CalibrationAttestation(BaseModel):
    """Anytime-valid exact-rational sequential calibration receipt (rejects 0-test claims)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "stonechisel.calibration.v1"
    pack_sha256: str
    alpha_gain: str = "1/20"
    delta_gain: str = "1/10"
    lambda_bet: str = "1/2"
    alpha_harm: str = "1/100"
    rho_harm: str = "1/20"
    min_trials: int = 10
    trials: list[CalibrationTrial] = Field(default_factory=list)
    wins: int = 0
    losses: int = 0
    ties: int = 0
    harms: int = 0
    gain_wealth_num: int = 1
    gain_wealth_den: int = 1
    harm_wealth_num: int = 1
    harm_wealth_den: int = 1
    status: Literal["admitted", "rejected", "insufficient_evidence"] = "insufficient_evidence"
    reason: str = ""


class PackManifest(BaseModel):
    """Top-level manifest.yaml for a Common Context Pack."""

    model_config = ConfigDict(extra="allow")

    schema_version: str = "stonechisel.pack.v1"
    pack_id: str
    version: str
    title: str
    license: str = "MIT"
    scope: str = "general"
    created_at: str = Field(default_factory=lambda: date.today().isoformat())
    publisher_key_id: str
    parent_pack_sha256: str | None = None
    dependencies: dict[str, str] = Field(default_factory=dict)
    qid_fingerprint: QidFingerprint
    limitations: list[str] = Field(default_factory=list)


class VerificationReport(BaseModel):
    """Offline verification & composition-safety verdict with checkable evidence."""

    model_config = ConfigDict(extra="forbid")

    ok: bool
    pack_ids: list[str] = Field(default_factory=list)
    integrity_ok: bool = False
    pcc_ok: bool = False
    calibration_status: Literal["admitted", "rejected", "insufficient_evidence"] = (
        "insufficient_evidence"
    )
    composition_qid_ok: bool = True
    combined_qid_score: float = 0.0
    qid_threshold: float = 0.0
    violated_policies: list[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    evidence_sha256: str = ""


class LeanCheckResult(BaseModel):
    """Result of optional cross-verification via the Lean 4 `pcc-check` binary."""

    model_config = ConfigDict(extra="forbid")

    available: bool = False
    binary_path: str | None = None
    verified: bool = False
    gain_verdict: Literal["admit", "reject", "error"] | None = None
    harm_verdict: Literal["admit", "reject", "error"] | None = None
    detail: str = ""


class OnboardSourceKind(StrEnum):
    AUTO = "auto"
    YOURCONTEXT = "yourcontext"
    OBSIDIAN = "obsidian"
    GIT_MARKDOWN = "git-markdown"
    AI_EXPORT = "ai-export"


class OnboardAction(StrEnum):
    IMPORT_PAGE = "import-page"
    IMPORT_DECISION = "import-decision"
    IMPORT_POLICY = "import-policy"
    COPY_EVIDENCE = "copy-evidence"
    QUARANTINE_PROPOSAL = "quarantine-proposal"
    SKIP = "skip"


class OnboardItemPlan(BaseModel):
    """One planned non-destructive migration item produced by `plan_onboard()`."""

    model_config = ConfigDict(extra="forbid")

    source_relpath: str
    target_relpath: str | None = None
    action: OnboardAction
    compartment: Compartment
    trust: TrustState
    published: bool = False
    asi06_signals: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    size_bytes: int = 0


class OnboardPlan(BaseModel):
    """Read-only preview plan for onboarding an existing context store."""

    model_config = ConfigDict(extra="forbid")

    source_root: str
    detected_kind: Literal["yourcontext", "obsidian", "git-markdown", "ai-export"]
    recommended_mode: Literal["in-place", "sovereign-copy"]
    advisory: str = ""
    source_mutated: bool = False
    items: list[OnboardItemPlan] = Field(default_factory=list)
    compartment_counts: dict[str, int] = Field(default_factory=dict)
    asi06_quarantined: int = 0
    skipped_count: int = 0
    warnings: list[str] = Field(default_factory=list)


class OnboardResult(BaseModel):
    """Result of dry-run or applied onboarding / ingestion."""

    model_config = ConfigDict(extra="forbid")

    source_root: str
    dest_root: str
    detected_kind: Literal["yourcontext", "obsidian", "git-markdown", "ai-export"]
    dry_run: bool
    source_mutated: bool = False
    written_files: list[str] = Field(default_factory=list)
    quarantined_proposals: list[str] = Field(default_factory=list)
    skipped_count: int = 0
    warnings: list[str] = Field(default_factory=list)


class StoreStatusReport(BaseModel):
    """Read-only summary of store health, compartments, proposals, mounts, and QID ledger."""

    model_config = ConfigDict(extra="forbid")

    root: str
    in_place: bool
    turn0_broadcast: str = "disabled_silent"
    qid_threshold: float = 4.0
    total_docs: int = 0
    compartment_counts: dict[str, int] = Field(default_factory=dict)
    pending_proposals: int = 0
    mounted_packs: list[str] = Field(default_factory=list)
    qid_ledger_entries: int = 0
    qid_ledger_score: float = 0.0
    qid_ledger_ok: bool = True
    lean_pcc_available: bool = False
    lean_pcc_path: str | None = None
