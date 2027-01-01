"""Read-only source discovery and destination boundaries."""

import re
import tomllib
from pathlib import Path
from typing import Literal

from stonechisel.models import Compartment
from stonechisel.store import CANONICAL_DIRS, init_store, resolve_layout

Kind = Literal["yourcontext", "obsidian", "git-markdown", "ai-export"]


def linked(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def files(source: Path, warnings: list[str] | None = None) -> list[Path]:
    """Return source-relative names, pruning linked directories before descent."""
    if linked(source):
        raise ValueError("Source must not be a link")
    if source.is_file():
        return [Path(source.name)]
    if not source.is_dir():
        raise ValueError(f"Expected a file or directory: {source}")

    def unreadable(error: OSError) -> None:
        if warnings is not None:
            warnings.append(f"Unable to list {error.filename}: {error.strerror}")

    result = []
    for root, dirs, names in source.walk(on_error=unreadable):
        kept: list[str] = []
        for d in sorted(dirs):
            if d.lower() in {".git", ".obsidian"} or linked(root / d):
                continue
            if d.startswith("."):
                if warnings is not None:
                    rel_dir = (root / d).relative_to(source).as_posix()
                    warnings.append(f"Skipped hidden directory: {rel_dir}")
                continue
            kept.append(d)
        dirs[:] = kept
        for name in names:
            path = root / name
            if name.lower() != ".git" and not linked(path) and path.is_file():
                result.append(path.relative_to(source))
    return sorted(result)


def transcript(path: Path) -> bool:
    if path.suffix.lower() not in {".txt", ".md", ".markdown"}:
        return False
    if path.name.casefold() == "claude.md":
        return False
    return bool(
        re.search(
            r"(?:^|[\W_])(chat(?:gpt)?|claude|conversation[s]?|transcript)(?:$|[\W_])",
            path.stem,
            re.I,
        )
    )


def detect_source_kind(source: Path) -> Kind:
    """Recognize explicit vault markers before falling back to ordinary Markdown."""
    if linked(source):
        raise ValueError("Source must not be a link")
    if source.is_file():
        if (
            source.suffix.lower() == ".json"
            or transcript(source)
            or source.suffix.lower() == ".txt"
        ):
            return "ai-export"
        return "git-markdown"
    if not source.is_dir():
        raise ValueError(f"Expected a file or directory: {source}")

    def directory(name: str) -> bool:
        path = source / name
        return not linked(path) and path.is_dir()

    config = source / "safe-pull.toml"
    if (
        (not linked(config) and config.is_file())
        or directory("20_context")
        or (directory("10_archive") and directory("30_exports"))
    ):
        return "yourcontext"
    if directory(".obsidian"):
        return "obsidian"
    export = source / "conversations.json"
    if not linked(export) and export.is_file():
        return "ai-export"
    git = source / ".git"
    if not linked(git) and git.exists():
        return "git-markdown"
    for path in files(source):
        if path.name.lower() == "conversations.json" or transcript(path):
            return "ai-export"
        if path.suffix.lower() == ".txt":
            try:
                with (source / path).open("rb") as stream:
                    sample = stream.read(8192)
            except OSError:
                continue
            if re.search(rb"(?im)^(?:human|user|assistant|chatgpt|claude):", sample):
                return "ai-export"
    return "git-markdown"


def configured_compartment(source: Path, warnings: list[str]) -> Compartment:
    config = source / "safe-pull.toml"
    if not linked(config) and config.is_file():
        try:
            with config.open("rb") as stream:
                value = tomllib.load(stream).get("default_compartment", "unclassified")
            return Compartment(value)
        except (OSError, ValueError, TypeError, RecursionError):
            warnings.append("Invalid safe-pull.toml default compartment, using unclassified")
    return Compartment.UNCLASSIFIED


def destination(root: Path, relative: str) -> Path:
    path = root
    for part in relative.split("/"):
        if not part or part in {".", ".."} or Path(part).anchor:
            raise ValueError(f"Invalid destination path: {relative}")
        path /= part
        if linked(path):
            raise ValueError(f"Linked destination path: {relative}")
    return path


def prepare_store(source: Path, dest: Path) -> Path:
    if linked(source) or not (source.is_dir() or source.is_file()):
        raise ValueError(f"Expected an unlinked file or directory: {source}")
    root, origin = dest.resolve(), source.resolve()
    if root.is_relative_to(origin) or origin.is_relative_to(root):
        raise ValueError("Source and destination must be disjoint")
    # init_store also creates the local index and writes defaults if absent.
    for name in (*CANONICAL_DIRS, "index.md", ".stonechisel.toml", ".local/index"):
        destination(root, name)
    if (root / ".stonechisel.toml").is_file() and resolve_layout(root).in_place:
        raise ValueError("An in-place store would expose raw Markdown evidence as active pages")
    init_store(root, in_place=False)
    return root
