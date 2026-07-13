"""Telegram status for the reduced fallback mode."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from hermes_cli.config import get_hermes_home

logger = logging.getLogger(__name__)

_WORKING = "working"
_ASSISTANT = "assistant"
_STATUS = {_WORKING: "Рабочий режим", _ASSISTANT: "Режим помощника"}
_NOTICE = {
    _WORKING: "Hermes вернулся в рабочий режим.",
    _ASSISTANT: "Hermes перешёл в режим помощника. Разработка и субагенты временно недоступны.",
}


class AvailabilityMode:
    """Persist one editable status message per Telegram chat."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or get_hermes_home() / "gateway" / "availability_mode.json"
        self._entries = self._load()

    def _load(self) -> dict[str, dict[str, str]]:
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(k): v for k, v in data.items() if isinstance(v, dict)}
        except (OSError, ValueError):
            pass
        return {}

    def _save(self) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self._path.with_suffix(".tmp")
            temporary.write_text(json.dumps(self._entries, ensure_ascii=False), encoding="utf-8")
            temporary.replace(self._path)
        except OSError as exc:
            logger.debug("availability mode state was not persisted: %s", exc)

    async def update(self, adapter: Any, chat_id: str, assistant_mode: bool) -> None:
        mode = _ASSISTANT if assistant_mode else _WORKING
        key = str(chat_id)
        entry = self._entries.get(key, {})
        previous = entry.get("mode")
        message_id = entry.get("message_id")

        if message_id and previous != mode:
            edited = await adapter.edit_message(chat_id, message_id, _STATUS[mode], finalize=True)
            if not edited.success:
                message_id = None

        if not message_id:
            sent = await adapter.send(chat_id, _STATUS[mode])
            if not sent.success or not sent.message_id:
                return
            message_id = str(sent.message_id)

        self._entries[key] = {"mode": mode, "message_id": message_id}
        self._save()
        if previous != mode and (previous is not None or mode == _ASSISTANT):
            await adapter.send(chat_id, _NOTICE[mode])
