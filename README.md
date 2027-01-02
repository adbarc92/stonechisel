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

## Installation

Use [uv](https://docs.astral.sh/uv/) with Python 3.12 or newer. Choose one way to get started.

```bash
uv tool install stonechisel   # Install the CLI from the package index
uv tool install -e .          # Or install an editable checkout from the repo root
uvx stonechisel demo          # Or try the demo without a persistent installation
```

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

## MCP Client Configuration

For clients that use `mcpServers`, add this stdio entry to your client configuration. Replace
`/absolute/path/to/store` with the absolute path to your initialized store. The client must be
able to find the installed `stonechisel` command. Stone Chisel never mutates global agent configs.

```json
{
  "mcpServers": {
    "stonechisel": {
      "command": "stonechisel",
      "args": ["mcp", "--store", "/absolute/path/to/store", "--domain", "work", "--role", "worker"]
    }
  }
}
```

This runs `stonechisel mcp --store <path> --domain work --role worker`. The worker exposes
only `route` and `pull` and stays silent until the client sends a request.

## OKF v0.3 Authoring & Policies

Start a Markdown page such as `pages/checkpoints.md` with YAML frontmatter. Set
`compartment` for visibility and `trust` for the review status. Use a store-relative
path and a real symbol so `stonechisel check` can detect code drift and flag expired notes.

```yaml
---
id: checkpoint-recovery
title: Checkpoint recovery
compartment: work
trust: human-reviewed
stale_after: "2028-01-31"
code_anchors:
  - path: src/checkpoints.py
    symbol: Checkpoint.restore
published: true
tags: [systems]
license: MIT
---
```

Use `published: true` only on work pages cleared for export. The tag above makes this page
eligible for `stonechisel stage systems-pack --tag systems`. Omit `published` to exclude it from packs.

Put mandatory rules in `policies/*.md`. For example, save this as `policies/recovery.md`.
The policy body accompanies `route` and `pull` requests in the work domain with
`--scope recovery`, independent of search ranking. Use `mandatory_for: ["*"]` for every scope.

```markdown
---
id: recovery-rule
title: Recovery checks
compartment: work
mandatory_for: [recovery]
---
Verify the checkpoint checksum before restoring it.
```

## Context Curation Workflow

From an initialized store, preview a separate inbox of notes first. Add `--apply` to
archive evidence and stage proposals while leaving the source untouched.

```bash
stonechisel ingest ../inbox
stonechisel ingest ../inbox --apply
stonechisel proposals list --state quarantined
```

For a manual edit, `tend` validates immediately by default. Use `--no-validate` to review
it first. This example assumes the inbox contained `runbook.md`.

```bash
stonechisel tend pages/recovery.md --action create --title "Recovery" \
  --content "Verify the checksum before restore." \
  --evidence evidence/ingested/runbook.md --no-validate
stonechisel proposals list --state quarantined
```

Copy a listed ID into `id`. Inspect the target, trust change, evidence, and full Markdown
before deciding whether to promote it. Only `approve` writes the target document.

```bash
id=REPLACE_WITH_PROPOSAL_ID
stonechisel proposals show "$id"
stonechisel proposals validate "$id"
# After successful validation and human review
stonechisel approve "$id"
stonechisel check --strict
```

To decline an edit before approval, run `stonechisel proposals reject "$id" --reason "Superseded by the runbook"`.
Single validation exits 1 on rejection. To process the whole quarantine, run
`stonechisel proposals validate --all`. A completed batch exits 0 even with rejections.
Inspect the results with `stonechisel proposals list --state rejected`. All
`proposals` commands accept `--store PATH` and `--json`.

---

## Active Context Seeking

Run `stonechisel seek` to preview changed source notes, uncited evidence, stale documents,
broken references and code drift. Each `--source` can be a file or directory outside the
store. Neither path may contain the other. The preview writes nothing.

Use `stonechisel seek --baseline --store ./soil --source ../notes` to record the
current notes without copying evidence or staging proposals. Later scans report new
and edited notes. `onboard --apply` records this baseline automatically.

```bash
stonechisel route "checkpoint durability" --store ./soil --record-gaps
stonechisel seek --store ./soil --source ../notes --source ../specs --json
stonechisel seek --store ./soil --source ../notes --source ../specs --apply --validate
stonechisel proposals list --store ./soil
```

`--apply` archives source bytes under `evidence/seek/` and stages proposals for review.
`--validate` checks those proposals without approving them. Sources stay read-only.
Use `--compartment` to choose the domain for new documents (default `work`).
The local `seek-state.json` cursor skips unchanged files. Work blocked by
`--max-proposals` (default 20) or `--enforce-budget` remains eligible next time.
Use `--today YYYY-MM-DD` for a reproducible check, or disable individual checks with
`--no-hygiene`, `--no-evidence` and `--no-gaps`.

Query logging is off by default. With `--record-gaps`, `route` and `mcp` save unanswered
query text, domain, count and last-seen time in the store's disposable
`.local/query-gaps.json`. The seek report lists these questions across domains, most
frequent first. They are advisory only and never become proposals.

---

## Overnight Intelligent Curators (`stonechisel curate`)

From the store root, choose an agent and set a limit for each run. Sources stay
read-only. Use `--no-sources` to clear saved paths. Run `curate config` without
overrides to inspect the current settings.

```bash
stonechisel curate config --provider ollama --model qwen3:32b --source ../notes --max-items 10
stonechisel curate packet --out ../packet.json
```

Inspect the packet before sharing it. It includes policies, related context, source
excerpts and a submission schema. Give it to a trusted agent and save its JSON
response as `../submissions.json`. Then stage and validate the suggestions for review.

```bash
stonechisel curate apply ../submissions.json
stonechisel curate utility
```

For an unattended pass, `stonechisel curate run --enforce-budget` sends the packet
to the configured CLI on stdin and stages its JSON response. Only run a command you
trust with this data. A provider may use the network. Budget enforcement blocks
specialists with negative net utility. Neither workflow approves proposals.

Use `stonechisel curate run --max-items 5` to limit one pass without changing the
saved configuration. Return an item's `candidate.fingerprint` as `fingerprint` on a
submission, or list it in `skipped_fingerprints` when no change is needed. The next
pass skips those source revisions until the notes change.

## Minimal Local Workbench UI (`stonechisel ui`)

```bash
stonechisel ui --domain work --json
```

Open the reported HTML file locally. The default is `.local/workbench.html`
(`.stonechisel/.local/workbench.html` in-place). Use `--out PATH` to change it or
repeat `--source PATH` to preview different sources. Keep the file private. It embeds
all proposals, curator settings, discovery results and query gaps. The domain
controls current-document previews. No server, network or browser launch is needed.

Compare Markdown in **Review Queue**, inspect **Context Radar** and **Store Health**,
or copy commands from **Curator Setup**. Choices live in the open page until you
download `decisions.json`. Inspect it, then run the copied command from the download
directory, or pass the file path explicitly.

```bash
stonechisel proposals apply-decisions ../decisions.json --json
stonechisel ui
```

The command accepts `{"decisions":[{"proposal_id":"…","decision":"validate"}]}`
or a bare array, including via `-` on stdin. Choose `validate`, `reject` (optional
`reason`) or `approve`. Only validated proposals can be approved. Check each result
even when the batch exits successfully. Regenerate and reload the snapshot after
applying decisions. Use `--no-record-utility` to skip approval and rejection telemetry.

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
| `stonechisel seek [--source PATH] [--apply] [--validate]` | Preview changes, hygiene findings, uncited evidence and query gaps, or stage proposals for review |
| `stonechisel proposals list [--state STATE]` | List proposals in creation order, optionally filtered by state |
| `stonechisel proposals show <id>` | Inspect the full edit, trust change, evidence, and any rejection reason |
| `stonechisel proposals validate <id>` or `--all` | Check one proposal or every quarantined proposal without promotion |
| `stonechisel proposals reject <id> [--reason TEXT]` | Reject an unapproved proposal and record the reviewer's reason |
| `stonechisel curate config\|packet\|apply\|run\|utility` | Configure a curator, exchange packets and submissions, run a pass or inspect budgets |
| `stonechisel ui [--source PATH] [--domain work] [--out PATH]` | Write a standalone offline review workbench |
| `stonechisel proposals apply-decisions <file-or-dash>` | Apply review decisions in order and report individual failures |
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
