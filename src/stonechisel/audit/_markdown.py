"""Local reference checks for Markdown bodies."""

import re
from collections.abc import Collection, Iterator
from pathlib import Path, PureWindowsPath
from urllib.parse import unquote

from stonechisel.models import CheckFinding
from stonechisel.store import _iter_markdown_files

_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)")
_REFERENCE = re.compile(
    r"(?P<ticks>`+)(?P<code>.+?)(?P=ticks)(?!`)|"
    r"\[\[(?P<wiki>[^\[\]\n|]+)(?:\|[^\[\]\n]*)?\]\]|"
    r"\[[^\[\]\n]*\]\(\s*(?P<link><[^>]+>|(?:[^\s()]|\([^()]*\))+)"
    r"""(?:\s+(?:"[^"]*"|'[^']*'|\([^()]*\)))?\s*\)"""
)
_EXTERNAL = re.compile(r"^(?:[a-zA-Z][\w+.-]*:|[/\\])")
_INLINE_PATH = re.compile(r"(?:\./)?(?P<folder>[\w.-]+)/(?:[\w.-]+/)*[\w.-]+")
_REPO_FOLDERS = {"src", "docs", "pages", "tests"}


def repo_path(root: Path, ref: str, *, base: Path | None = None) -> Path | None:
    """Resolve local references without accepting absolute paths or escaping symlinks."""
    if PureWindowsPath(ref).anchor or ":" in ref:
        return None
    try:
        target = ((base or root) / ref).resolve()
    except (OSError, ValueError, RuntimeError):
        return None
    return target if target.is_relative_to(root) else None


def _prose(body: str) -> Iterator[tuple[int, str]]:
    fence = ""
    for number, line in enumerate(body.splitlines(), 1):
        match = _FENCE.match(line)
        if not fence:
            if match:
                fence = match[1]
            else:
                yield number, line
        elif match and match[1].startswith(fence) and not match[2].strip():
            fence = ""


def _local_link(link: str) -> str | None:
    target = link.removeprefix("<").removesuffix(">").split("#", 1)[0].split("?", 1)[0]
    if not target or _EXTERNAL.match(target):
        return None
    if target.lower() in {"todo", "tbd", "url", "placeholder"} or "..." in target.split("/"):
        return None
    if any(c in target for c in "<>{}$*") or (link.startswith("<") and target.isidentifier()):
        return None
    return unquote(target)


def markdown_targets(
    root: Path, entries: list[tuple[str, Path]] | None = None
) -> set[str]:
    """Index repository paths and bare note names once, including non-store Markdown."""
    if entries is None:
        entries = _iter_markdown_files(root, in_place=True)
    return {
        key
        for relpath, path in entries
        for key in (path.stem.casefold(), relpath.casefold().removesuffix(".md"))
    }


def check_references(
    root: Path, relpath: str, body: str, targets: Collection[str], offset: int
) -> Iterator[CheckFinding]:
    """Check prose references, accounting for frontmatter in reported line numbers."""
    base = (root / relpath).parent
    for number, line in _prose(body):
        for match in _REFERENCE.finditer(line):
            if wiki := match["wiki"]:
                note = unquote(wiki.split("#", 1)[0].strip()).replace("\\", "/")
                if not note:
                    continue
                key = note.casefold().removesuffix(".md")
                if key in targets:
                    continue
                local = repo_path(root, note, base=base)
                if local is not None:
                    relative = local.relative_to(root).as_posix().casefold()
                    if relative.removesuffix(".md") in targets:
                        continue
                yield CheckFinding(
                    kind="broken-link",
                    file=relpath,
                    line=number + offset,
                    ref=note,
                    message=f"Missing wikilink target: {note}",
                )
            elif link := match["link"]:
                ref = _local_link(link)
                if ref is None:
                    continue
                target = repo_path(root, ref, base=base)
                if target is None or not target.exists():
                    yield CheckFinding(
                        kind="broken-link",
                        file=relpath,
                        line=number + offset,
                        ref=link,
                        message=f"Missing local link target: {ref}",
                    )
            else:
                code = match["code"].replace("\\", "/")
                path = _INLINE_PATH.fullmatch(code)
                if not path or path["folder"] in {".", ".."}:
                    continue
                folder = path["folder"]
                if folder not in _REPO_FOLDERS and not (root / folder).is_dir():
                    continue
                target = repo_path(root, code)
                if target is None or not target.exists():
                    yield CheckFinding(
                        kind="dead-path",
                        file=relpath,
                        line=number + offset,
                        ref=code,
                        message=f"Missing repository path: {code}",
                    )
