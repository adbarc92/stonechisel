# Stone Chisel (`stonechisel`)

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)

**Carve living truth out of noise.**

Stone Chisel is a local-first, MIT-licensed control plane for **sovereign OKF v0.3 context**, **Progressive Clarity retrieval**, **quarantined background gardening**, **read-only onboarding of existing context stores**, and **cryptographically verified Common Context Packs** whose cumulative privacy and calibration guarantees survive repeated releases, forks, and composition.

---

## Architecture

```mermaid
flowchart TD
    SRC["Existing Stores: Git Repo / Obsidian / yourcontext / AI Exports"] --> ONB["Read-Only Onboard & OWASP ASI06 Source Gate"]
    ONB --> SOIL["Plane 1: Sovereign Soil<br/>Git + OKF v0.3 Markdown<br/>+ .local/ Per-Domain Isolated SQLite FTS5"]
    SOIL <--> GARD["Plane 2: Quarantined Gardener Swarm<br/>Writes strictly to proposals/<br/>Auto Trust Downgrade & Utility Budgets"]
    SOIL --> PC["Plane 3: Progressive Clarity Membrane<br/>L0 Map (<8KB) -> L1 Opaque Handles -> L2 Slices -> L3 Full Docs<br/>+ Out-of-Band Mandatory Invariants"]
    SOIL --> EXP["Plane 4: One-Way SafePull Export<br/>Idempotent Scrub · Cumulative QID Ledger · Zero Git Ancestry"]
    PC --> MCP["2-Tool Read-Only Worker MCP (stdio)<br/>route + pull · Turn-0 disabled_silent"]
    EXP --> PACK["Common Context Packs (OKF v0.3)<br/>Ed25519 + Merkle · Lean 4 PCC · Exact-Rational Calibration"]
    PACK -.->|"Pinned, Trust-Downgraded Mounts"| SOIL
```

---

## Zero-System-Breakage Guarantees

Stone Chisel is engineered so testing or adopting it **cannot break your host machine, existing vaults, or agent harnesses**:

- **Zero global config mutation:** Never touches `~/.claude/`, `~/.gemini/`, `~/.codex/`, `~/.config/`, OS schedulers, PATH shims, or registries (verified mechanically by AST audit in `tests/test_zero_breakage.py`).
- **Zero-migration rollback (`init --here`):** Drops only `.stonechisel.toml` and `.stonechisel/.local/`. Delete those two entries to restore your repo bit-for-bit.
- **Read-only onboarding (`onboard`, `ingest`):** Defaults to `--dry-run`. Even with `--apply --dest <dir>`, Stone Chisel refuses overlapping source/destination paths and never modifies a single byte inside your source vault or export.
- **Turn-0 `disabled_silent`:** The stdio MCP server exposes strictly 2 read-only tools (`route`, `pull`), binds zero TCP sockets, emits zero unsolicited Turn-0 output, and exits cleanly on EOF.
- **Clear failure-mode split:** Disposable `.local/index/*.sqlite` caches self-heal from Markdown truth if corrupted; security-critical state (`releases/qid-ledger.json`, Ed25519 envelopes, PCC/calibration receipts, mandatory policies) always fails closed.

See [docs/SECURITY.md](docs/SECURITY.md) for the full threat model and explicit trust boundaries.

---

## Quickstart

### 1. Run the 1-Second Offline Decisive Product Test

Proves two individually safe packs, forked under a new publisher key and composed into a consumer store, are deterministically rejected with checkable QID evidence:

```bash
uvx stonechisel demo
```

### 2. Zero-Migration Day-1 Mode on Any Existing Repo

```bash
stonechisel init --here
stonechisel check --strict
stonechisel route "checkpoint durability"
stonechisel pull UNIT-<handle> --depth slice
stonechisel mcp --role worker
```

### 3. Onboard an Existing Context Store (Read-Only Dry-Run First)

Auto-detects and imports **`yourcontext` vaults**, **Obsidian vaults** (rewriting `[[wikilinks]]`, skipping `.obsidian/`), **Git Markdown repos/ADRs**, and **Claude/ChatGPT AI chat exports** (auto-quarantining any OWASP ASI06 prompt-injection payloads):

```bash
# 100% read-only preview (default)
stonechisel onboard ./my-existing-vault

# Copy into a brand-new disjoint Stone Chisel store (source untouched)
stonechisel onboard ./my-existing-vault --dest ./my-stonechisel-store --apply

# Inspect store health, compartments, proposals, mounts, and QID ledger
stonechisel status ./my-stonechisel-store
```

### 4. Publish, Fork, Verify Offline, and Compose Common Context Packs

```bash
# Generate an owner-only Ed25519 publisher keypair
stonechisel keys generate ./publisher.key.json

# Dry-run stage, then publish with Integrity + PCC + exact-rational Calibration certs
stonechisel stage systems-pack --tag systems --version 0.1.0 --store ./store --qid role=architect:1.5 --trials ./trials.json
stonechisel publish systems-pack --tag systems --version 0.1.0 --store ./store --key ./publisher.key.json --qid role=architect:1.5 --trials ./trials.json

# Fork under a new publisher key, verify offline, and check cumulative QID before mounting
stonechisel fork ./store/releases/systems-pack@0.1.0 --dest ./forked@0.1.1 --version 0.1.1 --key ./fork.key.json
stonechisel verify ./forked@0.1.1
stonechisel mount ./forked@0.1.1 --store ./consumer-store
```

---

## CLI Reference

| Command | Purpose |
|---|---|
| `stonechisel init [--here]` | Initialize a sovereign store or zero-migration in-place repository |
| `stonechisel onboard <src>` | Read-only preview (`--dry-run` default) or disjoint copy of `yourcontext`, Obsidian, Git Markdown, or AI exports |
| `stonechisel ingest <src>` | Archive source into `evidence/` and stage quarantined proposals under `proposals/` |
| `stonechisel check [--strict]` | Deterministic $0 CI: staleness, dead paths, broken links/`[[wikilinks]]`, `Class.method` code-anchor drift, schema errors, ASI06 scan |
| `stonechisel status [path]` | Read-only store health, compartments, pending proposals, mounted packs, QID ledger, and Lean `pcc-check` status |
| `stonechisel route <query>` | Progressive Clarity L0 flat map + L1 opaque handles (`UNIT-*`) + out-of-band mandatory invariants |
| `stonechisel pull <handles...>` | L2 surgical slice or L3 full document resolution under strict JSON byte caps |
| `stonechisel tend <target>` | Stage a quarantined Gardener proposal under `proposals/` (never mutates approved docs) |
| `stonechisel approve <id>` | Explicitly promote a validated proposal with automatic trust downgrade |
| `stonechisel keys generate\|show` | Create or inspect Ed25519 publisher keypairs |
| `stonechisel stage / publish / fork` | SafePull export, cumulative QID accounting, signing, and ancestry-preserving forks |
| `stonechisel verify / mount` | 100% offline verification + consumer-side cumulative QID composition gate |
| `stonechisel mcp [--role worker]` | Serve the 2-tool read-only Progressive Clarity MCP server over stdio |
| `stonechisel demo` | Run the offline Decisive Product Test |

---

## Formal Verification Kernel (`proofs/`)

Stone Chisel bundles a standalone, sorry-free, standard-axioms-only Lean 4 PCC kernel in `proofs/` (`PCC/Types.lean`, `PCC/Compile.lean`, `PCC/Betting.lean`, `PCC/AxiomAudit.lean`) proving:
- Authorization & non-interference (`compile_noninterference`, `foreign_record_invisible`),
- Dependency closure, consistency, and exact budget soundness & completeness (`compile_sound`, `compile_complete`),
- Turn-0 `disabled_silent` and at-most-once mount delivery (`disabled_silent`, `mount_at_most_once`),
- Exact-rational ($\mathbb{Q}$) anytime-valid betting & zero-harm supermartingale gates (`supermartingale_step`, `evalGainGate_iff`, `evalHarmGate_iff`).

Build the optional native verifier (`pcc-check`) when Lean 4 is installed:

```bash
cd proofs && lake build pcc-check
stonechisel verify ./path/to/pack@0.1.0 --lean-binary ./proofs/.lake/build/bin/pcc-check
```

When `pcc-check` is present on `PATH`, via `STONECHISEL_PCC_CHECK`, or built in `proofs/`, `verify` cross-checks calibration receipts directly against the Lean 4 binary and fails closed (`lean_pcc_mismatch`) on any discrepancy. When absent, exact-rational Python `Fraction` verification runs cleanly offline and reports `lean_verified: false`.

---

## Verified Today vs. Explicit Trust Boundaries

| Capability | Status |
|---|---|
| Per-domain physical SQLite FTS5 isolation & empty-domain revocation | Verified in CI (bit-for-bit BM25/IDF non-interference + disk purge) |
| Zero-system-breakage (no global config writes, read-only onboarding, clean rollback) | Verified in CI (AST audit + recursive SHA-256 tree snapshots) |
| OWASP ASI06 static gate (NFKC, zero-width, bidi, Cyrillic homoglyphs, role markers) | Verified in CI + `conformance/vectors.json` |
| Cumulative QID accounting across self-ledger, forks, key rotation, sequential mounts | Verified in CI (Decisive Product Test + fail-closed corrupt ledger) |
| Cross-publisher global cumulative QID when a publisher hides private offline releases | **Out of scope for offline v0.1.0** — requires a witnessed/anchored release registry |

## License

MIT
