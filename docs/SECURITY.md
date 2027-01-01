# Stone Chisel Security Model & Zero-Breakage Guarantees

Stone Chisel is built around a strict separation between **durable local truth** (Git + OKF v0.3 Markdown), **disposable derived state** (`.local/` per-domain SQLite indexes), **untrusted external/agent input** (`proposals/` quarantine + OWASP ASI06 source gate), and **cryptographically verified Common Context Packs** (`releases/` and `imports/`).

---

## 1. Zero-System-Breakage Guarantee

Stone Chisel is designed so experimenting with it **cannot break your host machine, editor, or agent harnesses**:

1. **Zero Global Config Mutation:** No code path in `stonechisel` writes to `~/.claude/`, `~/.gemini/`, `~/.codex/`, `~/.config/`, `~/.cursor/`, `~/.windsurf/`, OS schedulers (`cron`, `launchd`, Windows Task Scheduler), registries, or PATH shims. This invariant is enforced mechanically by static AST checks in `tests/test_zero_breakage.py`.
2. **Zero-Migration In-Place Rollback (`init --here`):** In-place mode creates only `.stonechisel.toml` and `.stonechisel/.local/` (gitignored). Deleting those two entries restores the repository bit-for-bit.
3. **Read-Only Onboarding (`onboard`, `ingest`):** Existing-store onboarding defaults to `--dry-run` (zero writes anywhere). Even with `--apply --dest <dir>`, Stone Chisel refuses overlapping source/destination paths and never modifies, renames, or chmods a single byte inside the source directory.
4. **Turn-0 `disabled_silent` & Zero Background Daemons:** The MCP server (`stonechisel mcp`) runs strictly over stdio, exposes only 2 read-only tools (`route`, `pull`), binds zero TCP sockets, emits zero unsolicited Turn-0 stdout/stderr bytes, and exits cleanly on EOF.
5. **Failure-Mode Split (Self-Healing Cache vs. Fail-Closed Security State):**
   - Disposable `.local/index/*.sqlite` files are derived caches; if corrupted, Stone Chisel wipes and rebuilds them cleanly from Markdown truth.
   - Security-critical state (`releases/qid-ledger.json`, Ed25519 signatures, Merkle roots, PCC attestations, calibration receipts, mandatory policies) **always fails closed**.

---

## 2. Threat Model & Trust Boundaries

| Boundary | Threat Mitigated | Mechanical Enforcement |
|---|---|---|
| **Domain / Compartment Isolation** | Cross-domain content leakage or BM25/IDF statistical side channels between private (`personal`, `finance`, `legal`, `health`) and `work`/`commons` queries | Physically separate SQLite/FTS5 DB per visibility domain (`.local/index/<domain>.sqlite`); empty domains purge their DB files on sync; `pull` re-verifies file revision hashes & compartments on every resolution |
| **Mandatory Policy Enforcement** | Semantic retrieval missing a required rule or truncating safety policies under tight token budgets | Out-of-band policy compilation from `policies/*.md` with live hot-reload; returns explicit `insufficient_budget` rather than silently truncating any mandatory invariant |
| **Quarantined Gardener Swarm** | Background agent poisoning approved docs, escalating trust, self-citing loops, or escaping via symlinks/reserved filenames | Specialists can write only JSON proposals under `proposals/`; target path allowlist (`pages/`, `decisions/`, `.md` only, no dotfiles/symlinks/junctions/Windows reserved names); automatic `human-reviewed -> machine-confirmed` (or `disputed`) downgrade; anti-collapse provenance & depth caps; counterfactual utility budgets |
| **OWASP ASI06 Source Gate** | Indirect prompt injection hidden in ingested docs, AI chat exports, wikis, HTML comments, zero-width chars, bidi overrides, fullwidth NFKC, or Cyrillic homoglyphs | Deterministic static scanner applied across `check`, `gardener` (both `title` and `content`), `onboard`/`ingest` (auto-quarantines flagged inputs), and `stage_pack`/`verify_pack_offline` (`no_asi06_injection` PCC predicate) |
| **Common Context Pack Integrity & Composition** | Tampered packs, zero-test-case signed calibration scores, secret/path leaks, and cross-release/fork differential QID re-identification | Path-bound domain-separated Merkle trees + Ed25519 envelopes; idempotent secret/PEM/SSH/URL-cred/path scrubber; exact-rational ($\mathbb{Q}$) anytime-valid betting & harm calibration rejecting zero-trial and underpowered claims; optional Lean 4 `pcc-check` cross-verification (fails closed on disagreement); cumulative QID accounting across owner ledger, forks, publisher key rotations, and sequential consumer mounts |

---

## 3. Explicit Trust Boundary for Cumulative QID Accounting

Cumulative quasi-identifier (QID) privacy accounting is **cryptographically enforceable within explicit trust scopes**:
- **Self-Publishing (Owner Side):** Enforced locally via the fail-closed `releases/qid-ledger.json` across every release from the store.
- **Consumer Composition & Forks (Consumer Side):** Enforced offline via `compose_and_mount_packs` across all packs mounted together or sequentially into `imports/`, even after a pack is forked under a new publisher key (`parent_pack_sha256` preserved, QID fingerprint verified against content Merkle root).
- **Fundamental Limit (Explicit):** An adversarial publisher operating offline can omit prior private releases they never declare to a consumer. Global cross-publisher cumulative bounds beyond consumer-observed packs require a witnessed/anchored release registry (out of scope for offline v0.1.0 verification).

---

## 4. Reporting Vulnerabilities

If you discover a bypass in the ASI06 scanner, scrubber, QID composition check, Merkle/Ed25519 verification, or quarantine path validator, open a security advisory or minimal reproduction test vector in `conformance/` so the regression stays locked permanently.
