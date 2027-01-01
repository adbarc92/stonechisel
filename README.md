# Stone Chisel (`stonechisel`)

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)

**Carve living truth out of noise.**

Stone Chisel is an open-source, local-first control plane for **sovereign personal context**, **Progressive Clarity retrieval**, **quarantined background gardening**, and **verified Common Context Packs** whose privacy and utility guarantees survive repeated releases, forks, and composition.

## Why Stone Chisel?

- **Zero-migration Day 1 (`stonechisel init --here`):** Works in-place on any existing Git repository or Obsidian folder. Immediately catches stale `CLAUDE.md`/`AGENTS.md` instructions, dead paths, expired `stale_after` dates, code-anchor drift, and OWASP ASI06 prompt-injection payloads (`stonechisel check`).
- **OKF v0.3 Sovereign Soil + Physically Isolated Indexes:** Plain Git + Markdown is durable truth. `.local/` SQLite/FTS5 indexes are physically separated per visibility domain (`private`, `work`, `commons/<pack>`) so mutating your private vault never leaks statistical/IDF signal into public or work queries.
- **Progressive Clarity (`L0`–`L3`) + Out-of-Band Mandatory Invariants:** Flat `<8 KB` topic map -> stable opaque handles -> surgical verified slices -> full docs via a 2-tool read-only worker MCP (`route`, `pull`). Mandatory invariants compile deterministically outside semantic ranking and fail closed (`insufficient_budget`) instead of silently truncating.
- **Quarantined Gardener Swarm (`stonechisel tend`):** Specialist background workers (`ingest`, `grow`, `prune`, `challenge`, `harvest`, `verify`) write strictly to `proposals/`. Agent edits automatically downgrade `human-reviewed` -> `machine-confirmed`, provenance deduplicates repeated summaries of one source, and specialist budgets are gated by counterfactual net utility.
- **Verified Common Context (`stage`, `publish`, `mount`, `verify`):** One-way surgical privacy export with zero private Git ancestry, **fail-closed cumulative QID accounting across releases and forks**, Ed25519 + Merkle integrity, Lean 4 formal PCC witnesses (`proofs/`), and exact-rational anytime-valid sequential calibration that rejects zero-test-case claims.

## Quickstart

```bash
# Install or run directly with uv
uvx stonechisel check .

# Initialize in-place on any existing Git repo or Obsidian vault
stonechisel init --here
stonechisel check --strict

# Progressive Clarity retrieval
stonechisel route "authentication invariants"
stonechisel pull UNIT-a1b2c3d4 --depth slice

# Serve the 2-tool read-only worker MCP over stdio
stonechisel mcp --role worker

# Stage, publish, verify offline, and safely compose Common Context Packs
stonechisel stage my-domain-pack
stonechisel publish my-domain-pack
stonechisel verify ./releases/my-domain-pack@0.1.0
stonechisel mount ./releases/my-domain-pack@0.1.0
```

## Formal Verification Kernel (`proofs/`)

Stone Chisel bundles a standalone, sorry-free, standard-axioms-only Lean 4 PCC kernel in `proofs/` proving:
- Authorization & non-interference (`compile_noninterference`),
- DAG dependency closure & exact byte/token budget soundness (`compile_sound`),
- Idempotence & Turn-0 `disabled_silent`,
- Exact-rational ($\mathbb{Q}$) anytime-valid betting & zero-harm supermartingale gates.

## License

MIT
