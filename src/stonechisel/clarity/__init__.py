"""Domain-local Progressive Clarity retrieval with mandatory, unranked policies."""

from __future__ import annotations

import hashlib
import re
import stat
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from typing import Literal

from pydantic import TypeAdapter, ValidationError

from stonechisel.models import (
    Compartment,
    HandleEntry,
    InvariantEntry,
    PullResponse,
    QueryGapRecord,
    ResolvedItem,
    RouteResponse,
)
from stonechisel.store import DomainIndexManager, SearchHit, parse_okf_document, resolve_layout

_GAPS = TypeAdapter(list[QueryGapRecord])
_GAP_LOCK = Lock()


def _gap_path(root: Path) -> Path | None:
    if root.is_symlink() or root.is_junction():
        return None
    layout = resolve_layout(root)
    path = layout.local_dir / "query-gaps.json"
    for part in (layout.local_dir.parent, layout.local_dir, path):
        if part.is_symlink() or part.is_junction():
            return None
    return path if not path.exists() or path.is_file() else None


def load_query_gaps(root: Path) -> list[QueryGapRecord]:
    """Rank unanswered questions by demand, tolerating a missing or corrupt cache."""
    path = _gap_path(root)
    if path is None:
        return []
    try:
        records = _GAPS.validate_json(path.read_bytes())
    except (FileNotFoundError, ValidationError):
        return []
    return sorted(records, key=lambda r: (-r.miss_count, r.query.casefold()))


def record_query_gap(root: Path, *, query: str, domain: str) -> None:
    query = " ".join(query.split())
    path = _gap_path(root)
    if path is None or not query:
        return
    with _GAP_LOCK:
        records = load_query_gaps(root)
        now = datetime.now(UTC).isoformat()
        for record in records:
            if record.domain == domain and record.query.casefold() == query.casefold():
                record.miss_count += 1
                record.last_seen = now
                break
        else:
            records.append(QueryGapRecord(query=query, domain=domain, last_seen=now))
        path.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=path.parent) as staging:
            temp = Path(staging) / path.name
            temp.write_bytes(_GAPS.dump_json(records, indent=2))
            temp.replace(path)


def _fits(response: RouteResponse | PullResponse, limit: int) -> bool:
    """Charge the compact UTF-8 JSON, including escaping and bytes_out's own digits."""
    fixed = len(response.model_dump_json().encode()) - len(str(response.bytes_out))
    size = fixed + 1
    while size != fixed + len(str(size)):
        size = fixed + len(str(size))
    if size > limit:
        return False
    response.bytes_out = size
    return True


def _slice(body: str) -> str:
    """Prefer the first prose paragraph over an isolated Markdown heading."""
    text = body.lstrip()[:1024]
    for paragraph in re.split(r"\n[ \t]*\n", text, maxsplit=2)[:2]:
        if paragraph and not paragraph.startswith("#"):
            return paragraph[:512].rstrip()
    return text.split("\n", 1)[0][:512]


def _append_item(response: PullResponse, item: ResolvedItem, limit: int) -> None:
    """Fit the longest character prefix without splitting an encoded character."""
    # A character costs at least one byte, even before JSON escaping.
    content = item.content[: limit - response.bytes_out]
    if not content and item.content:
        return
    item.content = content
    response.items.append(item)
    if _fits(response, limit):
        return

    # JSON escaping makes the encoded cost of a character variable.
    low, high = 0, len(content)
    while low < high:
        mid = (low + high + 1) // 2
        item.content = content[:mid]
        if _fits(response, limit):
            low = mid
        else:
            high = mid - 1
    if low:
        item.content = content[:low]
    else:
        response.items.pop()


class ProgressiveClarityEngine:
    """Index once per session and authorize each resolution in the bound domain."""

    def __init__(
        self, root: Path, *, domain: str = "work", role: str = "worker", record_gaps: bool = False
    ) -> None:
        self._record_gaps = record_gaps and not (root.is_symlink() or root.is_junction())
        self._domain = domain
        self.role = role
        self._index = DomainIndexManager(root)
        self._policies: dict[str, list[InvariantEntry]] = {}
        self._policy_signature: tuple[tuple[str, int, int, int], ...] = ()
        try:
            self._count = self._index.sync().get(domain, 0)
            self._refresh_policies()
        except Exception:
            self._index.close()
            raise
        self._verified: dict[str, tuple[int, int, str]] = {}

    @property
    def domain(self) -> str:
        """The domain shared by this session's policies and search index."""
        return self._domain

    def close(self) -> None:
        self._index.close()

    def _refresh_policies(self) -> None:
        """Detect atomic replacements as well as edits, additions and removals."""
        directory = self._index.layout.root / "policies"
        stamps: list[tuple[str, int, int, int]] = []
        if not directory.is_symlink():
            for path in directory.glob("*.md"):
                info = path.lstat()
                if stat.S_ISREG(info.st_mode):
                    stamps.append((path.name, info.st_ino, info.st_mtime_ns, info.st_size))
        signature = tuple(sorted(stamps))
        if signature != self._policy_signature:
            # Publish the signature only after all mandatory policies compile.
            self._policies = self._compile_policies() if signature else {}
            self._policy_signature = signature

    def _compile_policies(self) -> dict[str, list[InvariantEntry]]:
        layout = self._index.layout
        default = Compartment.WORK if layout.in_place else Compartment.UNCLASSIFIED
        policies: dict[str, list[InvariantEntry]] = defaultdict(list)
        for path in sorted((layout.root / "policies").glob("*.md")):
            if path.is_symlink() or not path.is_file():
                continue
            raw = path.read_bytes()
            meta, body = parse_okf_document(
                raw.decode(errors="replace"),
                fallback_id=f"policies-{path.stem}",
                default_compartment=default,
            )
            if meta.compartment != self.domain or not meta.mandatory_for:
                continue
            entry = InvariantEntry(
                id=meta.id,
                title=meta.title,
                body=body,
                revision_sha256=hashlib.sha256(raw).hexdigest(),
                bytes_size=len(body.encode()),
            )
            scopes = {scope.casefold() for scope in meta.mandatory_for}
            for scope in {"*"} if "*" in scopes else scopes:
                policies[scope].append(entry)
        return policies

    def _invariants(self, scope: str | None) -> list[InvariantEntry]:
        self._refresh_policies()
        entries = self._policies.get("*", [])
        if scope is not None and scope != "*":
            entries = entries + self._policies.get(scope.casefold(), [])
        return [entry.model_copy() for entry in entries]

    def route(
        self,
        query: str,
        *,
        scope: str | None = None,
        max_bytes: int = 8192,
        max_results: int = 8,
    ) -> RouteResponse:
        response = RouteResponse(mandatory_invariants=self._invariants(scope))
        if not _fits(response, max_bytes):
            return RouteResponse(error="insufficient_budget")

        limit = min(max_results, self._count)
        hits = self._index.search(query, domain=self.domain, limit=limit) if limit > 0 else []
        for hit in hits:
            if not self._current(hit, allow_cached=True):
                continue
            title = " ".join(hit.title.split())[:96]
            summary = " ".join(_slice(hit.body).split())[:160] or title
            response.topic_map.append(f"{hit.handle} {title}")
            response.handles.append(
                HandleEntry(
                    handle=hit.handle,
                    summary=summary,
                    scope=self.domain,
                    trust=hit.trust,
                    freshness=hit.freshness,
                    revision_sha256=hit.revision_sha256,
                    estimated_bytes=hit.size_bytes,
                )
            )
            if not _fits(response, max_bytes):
                response.topic_map.pop()
                response.handles.pop()
        if self._record_gaps and not response.handles and not response.error and query.strip():
            record_query_gap(self._index.layout.root, query=query, domain=self.domain)
        return response

    def _current(self, hit: SearchHit, *, allow_cached: bool = False) -> bool:
        """Refuse a deleted or changed document, including a compartment change."""
        if hit.compartment != self.domain:
            return False
        path = self._index.layout.root / hit.relpath
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size != hit.size_bytes:
                return False
            # Warm routes only stat ranked hits. Pull always checks the actual revision.
            stamp = (info.st_ino, info.st_mtime_ns, hit.revision_sha256)
            if allow_cached and self._verified.get(hit.relpath) == stamp:
                return True
            if hashlib.sha256(path.read_bytes()).hexdigest() != hit.revision_sha256:
                return False
            self._verified[hit.relpath] = stamp
            return True
        except OSError:
            return False

    def pull(
        self,
        handles: list[str],
        *,
        depth: Literal["slice", "full"] = "slice",
        scope: str | None = None,
        max_bytes: int = 5000,
    ) -> PullResponse:
        response = PullResponse(mandatory_invariants=self._invariants(scope))
        if not _fits(response, max_bytes):
            return PullResponse(error="insufficient_budget")

        requested = list(dict.fromkeys(handles))
        hits = self._index.get_by_handles(requested, domain=self.domain) if self._count else {}
        allowed: list[SearchHit] = []
        for handle in requested:
            hit = hits.get(handle)
            if hit is None or not self._current(hit):
                response.refused.append(handle)
            else:
                allowed.append(hit)
        if not _fits(response, max_bytes):
            return PullResponse(error="insufficient_budget")

        for hit in allowed:
            item = ResolvedItem(
                handle=hit.handle,
                depth=depth,
                content=_slice(hit.body) if depth == "slice" else hit.body,
                sources=list(hit.sources),
                trust=hit.trust,
                revision_sha256=hit.revision_sha256,
            )
            _append_item(response, item, max_bytes)
        return response
