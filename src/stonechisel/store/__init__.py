"""Sovereign Soil: OKF v0.3 Markdown store, Day-1 in-place mode, and per-domain SQLite FTS5 isolation."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from stonechisel.models import Compartment, KnowledgeObject, OKFMetadata, TrustState

CANONICAL_DIRS: tuple[str, ...] = (
    "evidence",
    "pages",
    "decisions",
    "policies",
    "proposals",
    "imports",
    "releases",
    ".local",
)

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".local",
        ".stonechisel",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        ".obsidian",
        "proofs",
    }
)

_DEFAULT_CONFIG_TOML = """# Stone Chisel configuration (OKF v0.3 compatible)
schema_version = "stonechisel.config.v1"
in_place = {in_place}
turn0_broadcast = "disabled_silent"
qid_threshold = 4.0
"""

_DEFAULT_INDEX_MD = """---
id: store-index
type: index
title: Stone Chisel Knowledge Store
trust: human-reviewed
compartment: work
---

# Knowledge Store Index

Generated OKF v0.3 entry point. Run `stonechisel route` for Progressive Clarity navigation.
"""

_WORD_RE = re.compile(r"[A-Za-z0-9_]+")
_DOMAIN_SAFE_RE = re.compile(r"[^a-z0-9._-]+")


@dataclass(frozen=True)
class StoreLayout:
    """Resolved filesystem paths for a Stone Chisel store or in-place repository."""

    root: Path
    in_place: bool
    config_path: Path
    local_dir: Path
    index_dir: Path


@dataclass(frozen=True)
class SearchHit:
    """One ranked FTS5 hit from an isolated domain database."""

    handle: str
    obj_id: str
    relpath: str
    title: str
    trust: TrustState
    compartment: Compartment
    revision_sha256: str
    score: float
    body: str
    sources: tuple[str, ...]
    freshness: str
    size_bytes: int


def resolve_layout(root: Path) -> StoreLayout:
    resolved = root.resolve()
    config_path = resolved / ".stonechisel.toml"
    in_place = False
    if config_path.is_file():
        text = config_path.read_text(encoding="utf-8", errors="replace")
        if re.search(r"(?m)^\s*in_place\s*=\s*true\s*$", text):
            in_place = True
    elif not (resolved / "pages").is_dir():
        in_place = True
    local_dir = (resolved / ".stonechisel" / ".local") if in_place else (resolved / ".local")
    return StoreLayout(
        root=resolved,
        in_place=in_place,
        config_path=config_path,
        local_dir=local_dir,
        index_dir=local_dir / "index",
    )


def init_store(root: Path, *, in_place: bool = False) -> StoreLayout:
    """Initialize either a full sovereign store or zero-migration Day-1 in-place mode."""
    resolved = root.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    if not in_place:
        for sub in CANONICAL_DIRS:
            (resolved / sub).mkdir(parents=True, exist_ok=True)
        index_md = resolved / "index.md"
        if not index_md.exists():
            index_md.write_text(_DEFAULT_INDEX_MD, encoding="utf-8")
        local_dir = resolved / ".local"
    else:
        local_dir = resolved / ".stonechisel" / ".local"
        local_dir.mkdir(parents=True, exist_ok=True)

    (local_dir / "index").mkdir(parents=True, exist_ok=True)
    config_path = resolved / ".stonechisel.toml"
    if not config_path.exists():
        config_path.write_text(
            _DEFAULT_CONFIG_TOML.format(in_place="true" if in_place else "false"),
            encoding="utf-8",
        )
    return StoreLayout(
        root=resolved,
        in_place=in_place,
        config_path=config_path,
        local_dir=local_dir,
        index_dir=local_dir / "index",
    )


def _split_frontmatter(raw: str) -> tuple[dict[str, Any], str]:
    normalized = raw.lstrip("\ufeff").replace("\r\n", "\n")
    if not normalized.startswith("---\n"):
        return {}, normalized
    end = normalized.find("\n---\n", 4)
    if end == -1:
        if normalized.endswith("\n---"):
            end = len(normalized) - 4
            body = ""
        else:
            return {}, normalized
    else:
        body = normalized[end + 5 :]
    yaml_block = normalized[4:end]
    loaded = yaml.safe_load(yaml_block)
    if not isinstance(loaded, dict):
        return {}, normalized
    return dict(loaded), body


def parse_okf_document(
    raw: str,
    *,
    fallback_id: str,
    default_compartment: Compartment = Compartment.WORK,
) -> tuple[OKFMetadata, str]:
    """Parse an OKF v0.3 Markdown file while preserving unknown extension keys."""
    meta_dict, body = _split_frontmatter(raw)
    if "id" not in meta_dict or not str(meta_dict.get("id", "")).strip():
        meta_dict["id"] = fallback_id
    if "compartment" not in meta_dict:
        meta_dict["compartment"] = default_compartment.value
    if "title" not in meta_dict or not str(meta_dict.get("title", "")).strip():
        m = re.search(r"(?m)^#\s+(.+?)\s*$", body)
        meta_dict["title"] = m.group(1).strip() if m else fallback_id
    meta = OKFMetadata.model_validate(meta_dict)
    return meta, body


def render_okf_document(metadata: OKFMetadata, body: str) -> str:
    """Render OKFMetadata + Markdown body with deterministic YAML frontmatter."""
    dumped = metadata.model_dump(mode="json", exclude_none=True)
    # Remove empty default lists to keep Markdown clean while preserving explicit fields
    cleaned: dict[str, Any] = {}
    for k, v in dumped.items():
        if v == [] and k in {"sources", "code_anchors", "mandatory_for", "tags"}:
            continue
        cleaned[k] = v
    yaml_text = yaml.safe_dump(cleaned, sort_keys=False, allow_unicode=True).strip()
    body_clean = body.lstrip("\n")
    if body_clean and not body_clean.endswith("\n"):
        body_clean += "\n"
    return f"---\n{yaml_text}\n---\n\n{body_clean}"


def write_okf_document(path: Path, metadata: OKFMetadata, body: str) -> Path:
    """Atomically write an OKF Markdown document."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = render_okf_document(metadata, body)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(rendered, encoding="utf-8")
    tmp.replace(path)
    return path


def _iter_markdown_files(root: Path, *, in_place: bool) -> list[Path]:
    found: list[Path] = []
    if in_place:
        scan_roots = [root]
    else:
        scan_roots = [
            root / d for d in ("pages", "decisions", "policies", "imports") if (root / d).is_dir()
        ]
        if (root / "CLAUDE.md").is_file():
            found.append(root / "CLAUDE.md")
        if (root / "AGENTS.md").is_file():
            found.append(root / "AGENTS.md")

    seen: set[Path] = set(found)
    for base in scan_roots:
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames[:] = sorted(
                d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")
            )
            for fname in sorted(filenames):
                if not fname.lower().endswith(".md"):
                    continue
                full = Path(dirpath) / fname
                if full.is_symlink() or full in seen:
                    continue
                seen.add(full)
                found.append(full)
    found.sort(key=lambda p: p.relative_to(root).as_posix())
    return found


def load_all_objects(root: Path) -> list[KnowledgeObject]:
    """Load all active OKF Markdown objects in a store or in-place repository."""
    layout = resolve_layout(root)
    objects: list[KnowledgeObject] = []
    for path in _iter_markdown_files(layout.root, in_place=layout.in_place):
        rel = path.relative_to(layout.root).as_posix()
        raw_bytes = path.read_bytes()
        rev = hashlib.sha256(raw_bytes).hexdigest()
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        default_comp = Compartment.WORK if layout.in_place else Compartment.UNCLASSIFIED
        fallback_id = re.sub(r"[^a-zA-Z0-9._-]+", "-", rel.removesuffix(".md")).strip("-")
        meta, body = parse_okf_document(
            raw_text, fallback_id=fallback_id or "doc", default_compartment=default_comp
        )
        st = path.stat()
        objects.append(
            KnowledgeObject(
                relpath=rel,
                abs_path=path,
                metadata=meta,
                body=body,
                revision_sha256=rev,
                mtime_ns=st.st_mtime_ns,
                size_bytes=st.st_size,
            )
        )
    return objects


def make_opaque_handle(domain: str, relpath: str, obj_id: str) -> str:
    """Stable opaque handle (`UNIT-<8hex>`) scoped to one visibility domain."""
    digest = hashlib.blake2b(f"{domain}\0{relpath}\0{obj_id}".encode(), digest_size=4).hexdigest()
    return f"UNIT-{digest}"


def _sanitize_domain(domain: str) -> str:
    cleaned = _DOMAIN_SAFE_RE.sub("_", domain.strip().lower()).strip("._-")
    return cleaned or "unclassified"


def _fts_query(raw_query: str) -> str:
    tokens = _WORD_RE.findall(raw_query.lower())
    if not tokens:
        return ""
    unique = list(dict.fromkeys(tokens))[:16]
    return " OR ".join(f'"{tok}"' for tok in unique)


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS docs (
    handle TEXT PRIMARY KEY,
    obj_id TEXT NOT NULL,
    relpath TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    trust TEXT NOT NULL,
    compartment TEXT NOT NULL,
    revision_sha256 TEXT NOT NULL,
    body TEXT NOT NULL,
    sources_json TEXT NOT NULL,
    freshness TEXT NOT NULL,
    mtime_ns INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL
);
CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5(
    title,
    body,
    content='docs',
    content_rowid='rowid'
);
"""


class DomainIndexManager:
    """Maintains physically separate SQLite FTS5 databases per visibility domain.

    Each visibility domain (e.g., `work`, `personal`, `commons`) gets its own isolated
    SQLite file under `.local/index/<domain>.sqlite`, preventing cross-domain IDF/BM25
    statistical side-channel leakage.
    """

    def __init__(self, root: Path) -> None:
        self.layout = resolve_layout(root)
        self.layout.index_dir.mkdir(parents=True, exist_ok=True)
        self._conns: dict[str, sqlite3.Connection] = {}

    def db_path_for(self, domain: str) -> Path:
        return self.layout.index_dir / f"{_sanitize_domain(domain)}.sqlite"

    def _connect(self, domain: str) -> sqlite3.Connection:
        key = _sanitize_domain(domain)
        if key not in self._conns:
            db_path = self.db_path_for(key)
            db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(_SCHEMA_SQL)
            self._conns[key] = conn
        return self._conns[key]

    def close(self) -> None:
        for conn in self._conns.values():
            conn.close()
        self._conns.clear()

    def sync(self) -> dict[str, int]:
        """Synchronize all active store objects into their respective per-domain SQLite DBs."""
        import json

        objects = load_all_objects(self.layout.root)
        by_domain: dict[str, list[KnowledgeObject]] = {}
        for obj in objects:
            if obj.relpath.startswith("policies/"):
                continue  # Mandatory policies are compiled out-of-band, never in semantic FTS
            domain = obj.metadata.compartment.value
            by_domain.setdefault(domain, []).append(obj)

        counts: dict[str, int] = {}
        for domain, domain_objs in by_domain.items():
            conn = self._connect(domain)
            existing = {
                row["relpath"]: (row["mtime_ns"], row["size_bytes"], row["revision_sha256"])
                for row in conn.execute(
                    "SELECT relpath, mtime_ns, size_bytes, revision_sha256 FROM docs"
                )
            }
            desired = {
                obj.relpath: (obj.mtime_ns, obj.size_bytes, obj.revision_sha256)
                for obj in domain_objs
            }
            if existing == desired:
                counts[domain] = len(domain_objs)
                continue

            with conn:
                conn.execute("DELETE FROM docs")
                for obj in domain_objs:
                    handle = make_opaque_handle(domain, obj.relpath, obj.metadata.id)
                    freshness = obj.metadata.verified or obj.metadata.stale_after or "unverified"
                    conn.execute(
                        """
                        INSERT INTO docs (
                            handle, obj_id, relpath, title, trust, compartment,
                            revision_sha256, body, sources_json, freshness, mtime_ns, size_bytes
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            handle,
                            obj.metadata.id,
                            obj.relpath,
                            obj.metadata.title,
                            obj.metadata.trust.value,
                            obj.metadata.compartment.value,
                            obj.revision_sha256,
                            obj.body,
                            json.dumps(obj.metadata.sources),
                            freshness,
                            obj.mtime_ns,
                            obj.size_bytes,
                        ),
                    )
                conn.execute("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')")
            counts[domain] = len(domain_objs)
        return counts

    def search(self, query: str, *, domain: str = "work", limit: int = 10) -> list[SearchHit]:
        """Search strictly within one isolated domain SQLite database."""
        import json

        db_path = self.db_path_for(domain)
        if not db_path.is_file():
            return []
        fts_q = _fts_query(query)
        conn = self._connect(domain)
        if not fts_q:
            rows = conn.execute(
                "SELECT *, 0.0 AS score FROM docs ORDER BY relpath ASC LIMIT ?",
                (limit,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT d.*, bm25(docs_fts) AS score
                FROM docs_fts
                JOIN docs d ON d.rowid = docs_fts.rowid
                WHERE docs_fts MATCH ?
                ORDER BY score ASC, d.relpath ASC
                LIMIT ?
                """,
                (fts_q, limit),
            ).fetchall()
        return [
            SearchHit(
                handle=str(r["handle"]),
                obj_id=str(r["obj_id"]),
                relpath=str(r["relpath"]),
                title=str(r["title"]),
                trust=TrustState(str(r["trust"])),
                compartment=Compartment(str(r["compartment"])),
                revision_sha256=str(r["revision_sha256"]),
                score=float(r["score"]),
                body=str(r["body"]),
                sources=tuple(json.loads(str(r["sources_json"]))),
                freshness=str(r["freshness"]),
                size_bytes=int(r["size_bytes"]),
            )
            for r in rows
        ]

    def get_by_handles(self, handles: list[str], *, domain: str = "work") -> dict[str, SearchHit]:
        """Resolve opaque handles strictly inside one isolated domain SQLite database."""
        import json

        db_path = self.db_path_for(domain)
        if not db_path.is_file() or not handles:
            return {}
        conn = self._connect(domain)
        placeholders = ",".join("?" for _ in handles)
        rows = conn.execute(
            f"SELECT *, 0.0 AS score FROM docs WHERE handle IN ({placeholders})",
            handles,
        ).fetchall()
        return {
            str(r["handle"]): SearchHit(
                handle=str(r["handle"]),
                obj_id=str(r["obj_id"]),
                relpath=str(r["relpath"]),
                title=str(r["title"]),
                trust=TrustState(str(r["trust"])),
                compartment=Compartment(str(r["compartment"])),
                revision_sha256=str(r["revision_sha256"]),
                score=0.0,
                body=str(r["body"]),
                sources=tuple(json.loads(str(r["sources_json"]))),
                freshness=str(r["freshness"]),
                size_bytes=int(r["size_bytes"]),
            )
            for r in rows
        }

    def list_domain_docs(self, *, domain: str = "work", limit: int = 100) -> list[SearchHit]:
        return self.search("", domain=domain, limit=limit)
