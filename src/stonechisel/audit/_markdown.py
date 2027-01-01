"""Local reference checks for Markdown bodies."""

import re
from collections.abc import Iterator
from pathlib import Path, PureWindowsPath
from urllib.parse import unquote

from stonechisel.models import CheckFinding, KnowledgeObject

_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)")
_REFERENCE = re.compile(
    r"`(?P<code>[^`]+)`|"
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


def check_references(root: Path, doc: KnowledgeObject) -> Iterator[CheckFinding]:
    """Translate body-relative references to file lines only for documents with findings."""
    findings = list(_body_findings(root, doc))
    if findings and doc.abs_path is not None:
        offset = doc.abs_path.read_bytes().count(b"\n") - doc.body.count("\n")
        for finding in findings:
            finding.line += offset
    yield from findings


def _body_findings(root: Path, doc: KnowledgeObject) -> Iterator[CheckFinding]:
    base = (root / doc.relpath).parent
    for number, line in _prose(doc.body):
        for match in _REFERENCE.finditer(line):
            if link := match["link"]:
                ref = _local_link(link)
                if ref is None:
                    continue
                target = repo_path(root, ref, base=base)
                if target is None or not target.exists():
                    yield CheckFinding(
                        kind="broken-link",
                        file=doc.relpath,
                        line=number,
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
                        file=doc.relpath,
                        line=number,
                        ref=code,
                        message=f"Missing repository path: {code}",
                    )
