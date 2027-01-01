"""Render exported chats one conversation at a time, including alternate branches."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any


def _messages(chat: dict[str, Any]) -> Iterator[dict[str, Any]]:
    mapping = chat.get("mapping")
    if isinstance(mapping, dict):
        # Prefer the declared tree order, while retaining orphaned or disconnected messages.
        nodes = {k: v for k, v in mapping.items() if isinstance(v, dict)}
        roots = [k for k, v in nodes.items() if not v.get("parent")]
        pending = list(reversed([*roots, *nodes]))
        while pending:
            node = nodes.pop(pending.pop(), None)
            if not node:
                continue
            children = node.get("children")
            if isinstance(children, list):
                pending.extend(k for k in reversed(children) if isinstance(k, str))
            if isinstance(node.get("message"), dict):
                yield node["message"]
    else:
        messages = chat.get("chat_messages", chat.get("messages"))
        if isinstance(messages, list):
            yield from (m for m in messages if isinstance(m, dict))


def _block(content: object) -> str:
    if isinstance(content, dict):
        content = content.get("parts") or content.get("text")
    if isinstance(content, list):
        return "\n".join(_block(part) for part in content).strip()
    return content.strip() if isinstance(content, str) else ""


def conversations(path: Path, text: str, warnings: list[str]) -> Iterator[tuple[str, str, str]]:
    """Yield title, rendered Markdown and the full decoded record for the source gate."""
    if path.suffix.lower() != ".json":
        yield path.stem, text, text
        return
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            data = data.get("conversations", [data])
        if not isinstance(data, list):
            raise ValueError("Expected a conversation list")
        for index, chat in enumerate(data, 1):
            if not isinstance(chat, dict):
                warnings.append(f"{path}: invalid conversation {index}")
                continue
            record = json.dumps(chat, ensure_ascii=False)
            try:
                record.encode()
            except UnicodeError:
                warnings.append(f"{path}: invalid Unicode in conversation {index}")
                record = record.encode(errors="replace").decode()
                chat = json.loads(record)
            title = _block(chat.get("name") or chat.get("title")) or f"Conversation {index}"
            blocks = [f"# {title}"]
            for message in _messages(chat):
                author = message.get("author")
                role = author.get("role") if isinstance(author, dict) else message.get("role")
                speaker = _block(message.get("sender") or role) or "Message"
                content = _block(message.get("text")) or _block(message.get("content"))
                if content:
                    blocks.append(f"## {speaker}\n\n{content}")
            if len(blocks) == 1:
                warnings.append(f"{path}: no recognizable messages in conversation {index}")
                # Preserve unknown formats as evidence only, unless the gate flags them.
                yield title, "", record
            else:
                yield title, "\n\n".join(blocks), record
    except (ValueError, RecursionError, OverflowError):
        warnings.append(f"{path}: malformed chat export, retained as evidence")
