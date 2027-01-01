"""Sovereign Soil: OKF v0.3 store, Day-1 in-place mode, and per-domain SQLite isolation."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from stonechisel.models import Compartment, KnowledgeObject, OKFMetadata, TrustState

_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_DUMPER = getattr(yaml, "CSafeDumper", yaml.SafeDumper)
_DOMAINS = frozenset(c.value for c in Compartment)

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
    loaded = yaml.load(yaml_block, Loader=_LOADER)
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
    yaml_text = yaml.dump(cleaned, Dumper=_DUMPER, sort_keys=False, allow_unicode=True).strip()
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


def _iter_markdown_files(root: Path, *, in_place: bool) -> list[tuple[str, Path]]:
    """Use directory entries for link checks without an extra stat per document."""
    found: list[tuple[str, Path]] = []

    def visit(directory: Path, prefix: str) -> None:
        with os.scandir(directory) as entries:
            for entry in entries:
                name = entry.name
                if entry.is_dir(follow_symlinks=False):
                    if name not in _SKIP_DIRS and not name.startswith("."):
                        visit(Path(entry.path), f"{prefix}{name}/")
                elif name.lower().endswith(".md") and entry.is_file(follow_symlinks=False):
                    found.append((prefix + name, Path(entry.path)))

    if in_place:
        visit(root, "")
    else:
        for name in ("pages", "decisions", "policies", "imports"):
            directory = root / name
            if directory.is_dir() and not directory.is_symlink():
                visit(directory, name + "/")
        for name in ("CLAUDE.md", "AGENTS.md"):
            path = root / name
            if path.is_file() and not path.is_symlink():
                found.append((name, path))
    return sorted(found)


def _parse_object(
    layout: StoreLayout, rel: str, path: Path, raw: bytes, revision: str
) -> KnowledgeObject:
    fallback = re.sub(r"[^a-zA-Z0-9._-]+", "-", rel.removesuffix(".md")).strip("-")
    meta, body = parse_okf_document(
        raw.decode("utf-8", errors="replace"),
        fallback_id=fallback or "doc",
        default_compartment=Compartment.WORK if layout.in_place else Compartment.UNCLASSIFIED,
    )
    return KnowledgeObject(
        relpath=rel,
        abs_path=path,
        metadata=meta,
        body=body,
        revision_sha256=revision,
        mtime_ns=path.stat().st_mtime_ns,
        size_bytes=len(raw),
    )


# YAML constructors can also raise ValueError (including Pydantic ValidationError)
# or OverflowError on malformed scalar values.
_DOCUMENT_ERRORS = (yaml.YAMLError, ValueError, OverflowError, RecursionError, OSError)


def _load_objects(root: Path, errors: list[tuple[str, str]] | None) -> list[KnowledgeObject]:
    layout = resolve_layout(root)
    objects: list[KnowledgeObject] = []
    for rel, path in _iter_markdown_files(layout.root, in_place=layout.in_place):
        try:
            raw = path.read_bytes()
            objects.append(_parse_object(layout, rel, path, raw, hashlib.sha256(raw).hexdigest()))
        except _DOCUMENT_ERRORS as exc:
            if errors is None:
                raise
            errors.append((rel, str(exc)))
    return objects


def load_all_objects(root: Path) -> list[KnowledgeObject]:
    """Load active Markdown objects, raising on the first invalid document."""
    return _load_objects(root, None)


def load_all_objects_resilient(root: Path) -> tuple[list[KnowledgeObject], list[tuple[str, str]]]:
    """Return valid objects and (relative path, diagnostic) for each failed document."""
    errors: list[tuple[str, str]] = []
    return _load_objects(root, errors), errors


def make_opaque_handle(domain: str, relpath: str, obj_id: str) -> str:
    """Stable opaque handle (`UNIT-<12hex>`) scoped to one visibility domain."""
    digest = hashlib.blake2b(f"{domain}\0{relpath}\0{obj_id}".encode(), digest_size=6).hexdigest()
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
CREATE TRIGGER IF NOT EXISTS docs_ai AFTER INSERT ON docs BEGIN
    INSERT INTO docs_fts(rowid, title, body) VALUES (new.rowid, new.title, new.body);
END;
CREATE TRIGGER IF NOT EXISTS docs_ad AFTER DELETE ON docs BEGIN
    INSERT INTO docs_fts(docs_fts, rowid, title, body)
    VALUES ('delete', old.rowid, old.title, old.body);
END;
CREATE TRIGGER IF NOT EXISTS docs_au AFTER UPDATE ON docs BEGIN
    INSERT INTO docs_fts(docs_fts, rowid, title, body)
    VALUES ('delete', old.rowid, old.title, old.body);
    INSERT INTO docs_fts(rowid, title, body) VALUES (new.rowid, new.title, new.body);
END;
"""

_UPSERT_SQL = """
INSERT INTO docs (
    handle, obj_id, relpath, title, trust, compartment,
    revision_sha256, body, sources_json, freshness, mtime_ns, size_bytes
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(relpath) DO UPDATE SET
    handle=excluded.handle, obj_id=excluded.obj_id, title=excluded.title,
    trust=excluded.trust, compartment=excluded.compartment,
    revision_sha256=excluded.revision_sha256, body=excluded.body,
    sources_json=excluded.sources_json, freshness=excluded.freshness,
    mtime_ns=excluded.mtime_ns, size_bytes=excluded.size_bytes
"""


def _doc_values(obj: KnowledgeObject) -> tuple[str | int, ...]:
    meta = obj.metadata
    return (
        make_opaque_handle(meta.compartment.value, obj.relpath, meta.id),
        meta.id,
        obj.relpath,
        meta.title,
        meta.trust.value,
        meta.compartment.value,
        obj.revision_sha256,
        obj.body,
        json.dumps(meta.sources),
        meta.verified or meta.stale_after or "unverified",
        obj.mtime_ns,
        obj.size_bytes,
    )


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
        if domain not in self._conns:
            self.layout.index_dir.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self.db_path_for(domain))
            try:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
                # CREATE IF NOT EXISTS cannot backfill a missing external-content
                # table. Invalidate the pair before trusting any cached revisions.
                tables = conn.execute(
                    "SELECT name FROM sqlite_schema WHERE name IN ('docs', 'docs_fts')"
                ).fetchall()
                if len(tables) == 1:
                    raise sqlite3.DatabaseError("Incomplete disposable index")
                conn.executescript(_SCHEMA_SQL)
            except sqlite3.DatabaseError:
                conn.close()
                raise
            self._conns[domain] = conn
        return self._conns[domain]

    def close(self) -> None:
        for conn in self._conns.values():
            conn.close()
        self._conns.clear()

    def _discard(self, path: Path) -> None:
        conn = self._conns.pop(path.stem, None)
        if conn is not None:
            conn.close()
        for suffix in ("", "-wal", "-shm"):
            path.with_name(path.name + suffix).unlink(missing_ok=True)

    def _reset_failed(self, domain: str, exc: sqlite3.DatabaseError) -> None:
        # Never unlink a healthy database under another writer.
        code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
        if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            raise exc
        self._discard(self.db_path_for(domain))

    def _cached_documents(self) -> tuple[dict[str, set[str]], dict[tuple[str, str], str]]:
        existing: dict[str, set[str]] = {}
        cached: dict[tuple[str, str], str] = {}
        paths = {self.db_path_for(domain) for domain in self._conns}
        if self.layout.index_dir.is_dir():
            for file in self.layout.index_dir.glob("*.sqlite*"):
                if file.suffix in {".sqlite", ".sqlite-wal", ".sqlite-shm"}:
                    paths.add(file.with_suffix(".sqlite"))
        for path in paths:
            domain = path.stem
            if domain not in _DOMAINS or path.is_symlink():
                # Never delete unrelated user/external SQLite databases or links.
                continue
            if not path.exists():
                self._discard(path)
                continue
            try:
                rows = self._connect(domain).execute(
                    "SELECT relpath, revision_sha256, obj_id, handle, compartment FROM docs"
                ).fetchall()
            except sqlite3.DatabaseError as exc:
                self._reset_failed(domain, exc)
                continue
            existing[domain] = {row["relpath"] for row in rows}
            for rel, revision, obj_id, handle, compartment in rows:
                if compartment == domain and handle == make_opaque_handle(domain, rel, obj_id):
                    cached[rel, revision] = domain
        return existing, cached

    def sync(self) -> dict[str, int]:
        """Hash every active document once. Only parse and index changed revisions."""
        return self._sync(retry=True)

    def _sync(self, *, retry: bool) -> dict[str, int]:
        existing, cached = self._cached_documents()
        desired: dict[str, set[str]] = defaultdict(set)
        changes: dict[str, list[KnowledgeObject]] = defaultdict(list)
        for rel, path in _iter_markdown_files(self.layout.root, in_place=self.layout.in_place):
            if rel.partition("/")[0].casefold() == "policies":
                continue  # Policies never participate in semantic ranking.
            try:
                raw = path.read_bytes()
                revision = hashlib.sha256(raw).hexdigest()
                cached_domain = cached.get((rel, revision))
                if cached_domain is not None:
                    desired[cached_domain].add(rel)
                    continue
                obj = _parse_object(self.layout, rel, path, raw, revision)
            except _DOCUMENT_ERRORS:
                # An invalid or unreadable replacement must revoke the prior revision.
                continue
            domain = obj.metadata.compartment.value
            changes[domain].append(obj)
            desired[domain].add(rel)

        for domain in existing.keys() - desired.keys():
            self._discard(self.db_path_for(domain))
        for domain, active in desired.items():
            removed = existing.get(domain, set()) - active
            if not removed and domain not in changes:
                continue
            try:
                with self._connect(domain) as conn:
                    conn.executemany("DELETE FROM docs WHERE relpath = ?", ((p,) for p in removed))
                    conn.executemany(_UPSERT_SQL, map(_doc_values, changes[domain]))
            except sqlite3.DatabaseError as exc:
                if not retry:
                    raise
                self._reset_failed(domain, exc)
                # Re-read Markdown since the discarded index supplied unchanged rows.
                return self._sync(retry=False)
        return {domain: len(paths) for domain, paths in desired.items()}

    def _query(self, domain: str, sql: str, params: Sequence[str | int]) -> list[SearchHit]:
        path = self.db_path_for(domain)
        if domain not in _DOMAINS or not path.is_file() or path.is_symlink():
            return []
        try:
            rows = self._connect(domain).execute(sql, params).fetchall()
        except sqlite3.DatabaseError as exc:
            self._reset_failed(domain, exc)
            if domain not in self.sync():
                return []
            rows = self._connect(domain).execute(sql, params).fetchall()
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

    def search(self, query: str, *, domain: str = "work", limit: int = 10) -> list[SearchHit]:
        """Search strictly within one isolated domain SQLite database."""
        fts_q = _fts_query(query)
        if not fts_q:
            return self._query(
                domain, "SELECT *, 0.0 AS score FROM docs ORDER BY relpath ASC LIMIT ?", (limit,)
            )
        return self._query(
            domain,
            """
            SELECT d.*, bm25(docs_fts) AS score
            FROM docs_fts
            JOIN docs d ON d.rowid = docs_fts.rowid
            WHERE docs_fts MATCH ?
            ORDER BY score ASC, d.relpath ASC
            LIMIT ?
            """,
            (fts_q, limit),
        )

    def get_by_handles(self, handles: list[str], *, domain: str = "work") -> dict[str, SearchHit]:
        """Resolve opaque handles strictly inside one isolated domain SQLite database."""
        hits: dict[str, SearchHit] = {}
        # Keep even large MCP requests below SQLite's bind parameter limit.
        for start in range(0, len(handles), 900):
            batch = handles[start : start + 900]
            placeholders = ",".join("?" for _ in batch)
            sql = f"SELECT *, 0.0 AS score FROM docs WHERE handle IN ({placeholders})"
            hits.update((hit.handle, hit) for hit in self._query(domain, sql, batch))
        return hits

    def list_domain_docs(self, *, domain: str = "work", limit: int = 100) -> list[SearchHit]:
        return self.search("", domain=domain, limit=limit)
