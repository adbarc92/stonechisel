"""Self-contained, read-only snapshots for human review."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from pathlib import Path

from stonechisel.audit import scan_asi06_injection
from stonechisel.clarity import load_query_gaps
from stonechisel.gardener import (
    CURATOR_PRESETS,
    GardenerRuntime,
    WriteQuarantineError,
    _atomic_destination,
    load_curator_config,
    seek_context,
    summarize_utility,
)
from stonechisel.models import Compartment, CuratorConfig
from stonechisel.onboard._source import linked
from stonechisel.status import collect_store_status
from stonechisel.store import CANONICAL_DIRS, load_all_objects_resilient, resolve_layout

from ._template import DATA_TAG, TEMPLATE

__all__ = ["build_workbench_html", "write_workbench_html"]

_ESCAPES = str.maketrans({char: f"\\u{ord(char):04x}" for char in "<>&\u2028\u2029"})


def _render(root: Path, config: CuratorConfig, sources: Sequence[Path] | None, domain: str) -> str:
    origins = [Path(s) for s in config.sources] if sources is None else sources
    seek = seek_context(root, sources=origins, dry_run=True)
    gardener = GardenerRuntime(root)
    objects, _ = load_all_objects_resilient(root)
    # Use the same parsed snapshot for compartment checks and body previews.
    visible = {
        obj.relpath: obj.body[:12000]
        for obj in objects
        if obj.metadata.compartment in (domain, Compartment.UNCLASSIFIED)
    }
    proposals = []
    for prop in gardener.list_proposals():
        current = None
        try:
            gardener._target(prop.target_relpath)
        except (WriteQuarantineError, OSError):
            pass
        else:
            current = visible.get(prop.target_relpath)
        proposals.append(
            {
                **prop.model_dump(mode="json"),
                "current_content": current,
                "asi06_signals": scan_asi06_injection(prop.title + "\n" + prop.content),
            }
        )

    payload = {
        "store": collect_store_status(root, objects).model_dump(mode="json"),
        "domain": domain,
        "sources": seek.sources_scanned,
        "proposals": proposals,
        "config": config.model_dump(mode="json"),
        "presets": CURATOR_PRESETS,
        "utility": [row.model_dump(mode="json") for row in summarize_utility(root)],
        "candidates": [c.model_dump(mode="json") for c in seek.candidates[:200]],
        "candidate_count": len(seek.candidates),
        "gaps": [gap.model_dump(mode="json") for gap in load_query_gaps(root)],
        "windows": sys.platform == "win32",
    }
    # The HTML parser recognizes closing script tags even inside JSON strings.
    data = json.dumps(payload, ensure_ascii=False, allow_nan=False).translate(_ESCAPES)
    return TEMPLATE.replace("<!--DATA-->", DATA_TAG + data + "</script>")


def build_workbench_html(
    store_root: Path, *, sources: Sequence[Path] | None = None, domain: str = "work"
) -> str:
    """Build an offline review page without writing to the store or its sources."""
    return _render(store_root, load_curator_config(store_root), sources, domain)


def _check_output(root: Path, output: Path, sources: Sequence[Path]) -> Path:
    if linked(output) or any(linked(parent) for parent in output.absolute().parents):
        raise ValueError("Workbench output must not use symlinks or junctions")
    dest = output.resolve()
    if any(dest.is_relative_to(s.resolve()) for s in sources):
        raise ValueError("Workbench output must be outside read-only sources")
    layout = resolve_layout(root)
    if dest.is_relative_to(layout.root) and dest != layout.local_dir / "workbench.html":
        parts = dest.relative_to(layout.root).parts
        protected = (*CANONICAL_DIRS, ".stonechisel", ".stonechisel.toml", ".git")
        if (
            not parts
            or parts[0].casefold() in protected
            or (dest.exists() and dest.suffix.casefold() == ".md")
        ):
            raise ValueError("Workbench output would overwrite protected store content")
    return dest


def write_workbench_html(
    store_root: Path,
    output_path: Path,
    *,
    sources: Sequence[Path] | None = None,
    domain: str = "work",
) -> Path:
    """Atomically publish a snapshot outside protected content and read-only sources."""
    config = load_curator_config(store_root)
    protected = [Path(s) for s in config.sources]
    if sources:
        protected.extend(sources)
    dest = _check_output(store_root, output_path, protected)
    html = _render(store_root, config, sources, domain)
    with _atomic_destination(dest) as temp:
        temp.write_text(html, encoding="utf-8", newline="\n")
    return dest


def workbench_metadata(path: Path) -> dict[str, str | int]:
    """Report counts from the exported snapshot without repeating discovery."""
    raw = path.read_bytes()
    data = json.loads(raw.split(DATA_TAG.encode(), 1)[1].split(b"</script>", 1)[0])
    return {
        "path": str(path),
        "bytes": len(raw),
        "proposals": len(data["proposals"]),
        "candidates": len(data["candidates"]),
    }
