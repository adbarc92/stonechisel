"""Deterministic checks over a Stone Chisel store or in-place repository."""

import ast
import hashlib
import re
from datetime import date
from pathlib import Path

from stonechisel.models import CheckFinding, CheckReport, CodeAnchor
from stonechisel.store import load_all_objects

from ._injection import scan_asi06_injection
from ._markdown import check_references, repo_path

__all__ = ["run_check", "scan_asi06_injection"]


def _binds(target: ast.expr, symbol: str) -> bool:
    if isinstance(target, (ast.Tuple, ast.List)):
        return any(_binds(item, symbol) for item in target.elts)
    if isinstance(target, ast.Starred):
        return _binds(target.value, symbol)
    return isinstance(target, ast.Name) and target.id == symbol


def _has_symbol(path: Path, source: bytes, symbol: str) -> bool:
    if path.suffix.lower() not in {".py", ".pyi"}:
        pattern = rf"(?<!\w){re.escape(symbol)}(?!\w)"
        return re.search(pattern, source.decode("utf-8", errors="replace")) is not None

    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == symbol:
                return True
        elif isinstance(node, ast.Assign):
            if any(_binds(target, symbol) for target in node.targets):
                return True
        elif isinstance(node, ast.AnnAssign) and _binds(node.target, symbol):
            return True
    return False


def _anchor_error(root: Path, anchor: CodeAnchor) -> str | None:
    path = repo_path(root, anchor.path)
    if path is None or not path.is_file():
        return f"Missing code file under repository root: {anchor.path}"
    if not (anchor.symbol or anchor.sha256_prefix):
        return None
    try:
        source = path.read_bytes()
        if anchor.symbol and not _has_symbol(path, source, anchor.symbol):
            return f"Missing symbol {anchor.symbol} in {anchor.path}"
    except (OSError, SyntaxError, ValueError):
        return f"Cannot read or parse {anchor.path}"
    prefix = anchor.sha256_prefix
    if prefix and not hashlib.sha256(source).hexdigest().startswith(prefix.lower()):
        return f"SHA-256 prefix mismatch for {anchor.path}"
    return None


def _check_date(file: str, stale_after: str, as_of: date) -> CheckFinding | None:
    try:
        expiry = date.fromisoformat(stale_after)
    except ValueError:
        return CheckFinding(
            kind="schema-error",
            file=file,
            ref=stale_after,
            message="Expected an ISO date for stale_after",
        )
    if expiry < as_of:
        return CheckFinding(
            kind="stale-doc",
            file=file,
            ref=stale_after,
            message=f"Document expired after {stale_after}",
        )
    return None


def run_check(root: Path, *, today: str | None = None) -> CheckReport:
    """Check each active document once, including root CLAUDE.md and AGENTS.md."""
    root = root.resolve()
    as_of = date.fromisoformat(today) if today is not None else date.today()
    objects = load_all_objects(root)
    report = CheckReport(root=str(root), today=as_of.isoformat(), docs_checked=len(objects))
    for doc in objects:
        stale_after = doc.metadata.stale_after
        if stale_after is not None and (finding := _check_date(doc.relpath, stale_after, as_of)):
            report.findings.append(finding)
        for anchor in doc.metadata.code_anchors:
            if error := _anchor_error(root, anchor):
                report.findings.append(
                    CheckFinding(
                        kind="code-drift", file=doc.relpath, ref=anchor.path, message=error
                    )
                )
        report.findings.extend(check_references(root, doc))
        for signal in scan_asi06_injection(doc.body):
            report.findings.append(
                CheckFinding(
                    kind="asi06-injection",
                    file=doc.relpath,
                    ref=signal,
                    message=f"Possible ASI06 injection ({signal})",
                )
            )
    return report
