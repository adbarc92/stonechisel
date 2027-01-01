"""Import inert note metadata and resolve vault-local links without opening targets."""

import posixpath
import re
from pathlib import Path
from urllib.parse import quote

import yaml

from stonechisel.models import OKFMetadata

_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)")
_TOKEN = re.compile(r"`+[^`\n]+`+|\[\[([^\]\n|]+)(?:\|([^\]\n]*))?\]\]|(?<![\w/#])#([\w/-]+)")


class Vault:
    def __init__(self, notes: list[Path]) -> None:
        self.targets: set[str] = set()
        self.paths: dict[str, str] = {}
        self.stems: dict[str, list[str]] = {}
        for path in notes:
            if path.suffix.lower() == ".md":
                name = path.as_posix()
                self.paths[name.casefold()] = name
                self.stems.setdefault(path.stem.casefold(), []).append(name)

    def resolve(self, parent: str, name: str) -> str | None:
        key = name.casefold()
        if not key.endswith(".md"):
            key += ".md"
        local = posixpath.normpath(posixpath.join(parent, key))
        if target := self.paths.get(local.casefold()) or self.paths.get(key.lstrip("/")):
            return target
        options = self.stems.get(key[:-3], [])
        return options[0] if len(options) == 1 else None

    def rewrite(self, note: Path, body: str, tags: list[str], warnings: list[str]) -> str:
        parent = note.parent.as_posix()

        def replace(match: re.Match[str]) -> str:
            if match[3]:
                tags.append(match[3])
            if not match[1]:
                return match[0]
            name, _, anchor = match[1].strip().partition("#")
            target = self.resolve(parent, name) if name else note.as_posix()
            if not target:
                warnings.append(f"{note}: unresolved wikilink {name}")
                return match[0]
            self.targets.add(target)
            link = quote(posixpath.relpath(target, parent))
            if anchor:
                link += "#" + quote(anchor)
            return f"[{match[2] or match[1]}]({link})"

        lines = body.splitlines(keepends=True)
        fence = ""
        for index, line in enumerate(lines):
            marker = _FENCE.match(line)
            if fence:
                if marker and marker[1].startswith(fence) and not marker[2].strip():
                    fence = ""
            elif marker:
                fence = marker[1]
            else:
                lines[index] = _TOKEN.sub(replace, line)
        return "".join(lines)


def parse_note(
    path: Path, text: str, vault: Vault | None, warnings: list[str]
) -> tuple[OKFMetadata, str]:
    body = text.replace("\r\n", "\n")
    title = ""
    tags: list[str] = []
    verified = None
    if body.startswith("---\n"):
        end = re.search(r"(?m)^---[ \t]*$", body[4:])
        try:
            if not end:
                raise ValueError("Unclosed frontmatter")
            # Only strings and lists are needed. Avoid implicit dates and tag constructors.
            fields = yaml.load(body[4 : 4 + end.start()], Loader=yaml.BaseLoader)
            if fields is None:
                fields = {}
            if not isinstance(fields, dict):
                raise ValueError("Expected a mapping")
            # Only descriptive fields cross the boundary. Never inherit trust, policy or scope.
            if isinstance(fields.get("title"), str):
                title = fields["title"].strip()
            if isinstance(fields.get("verified"), str):
                verified = str(fields["verified"])
            values = fields.get("tags")
            if isinstance(values, str):
                values = re.split(r"[\s,]+", values)
            if isinstance(values, list):
                tags = [v.lstrip("#") for v in values if isinstance(v, str) and v]
            # YAML escape sequences can decode to invalid Unicode surrogate values.
            for value in (title, verified or "", *tags):
                value.encode()
            body = body[4 + end.end() :].lstrip("\n")
        except (yaml.YAMLError, ValueError, TypeError, OverflowError, RecursionError):
            title, verified, tags = "", None, []
            warnings.append(f"{path}: malformed YAML frontmatter preserved as text")
    if not title:
        heading = re.search(r"(?m)^#[ \t]+(.+)$", body)
        title = heading[1].strip() if heading else path.stem
        if vault:
            title = re.sub(r"\s+#[\w/-]+", "", title)
    if vault:
        body = vault.rewrite(path, body, tags, warnings)
    return OKFMetadata(
        id=path.as_posix(), title=title, tags=list(dict.fromkeys(tags)), verified=verified
    ), body
