"""Local JSONL disk retry queue for resilient outbound agent communication."""

import json
from pathlib import Path
from typing import Any


class LocalRetryQueue:
    """Append-only local queue retaining unsent sanitized batches during network outages."""

    def __init__(self, spool_file: Path) -> None:
        self._spool_file = spool_file
        self._spool_file.parent.mkdir(parents=True, exist_ok=True)

    def enqueue(self, batch: dict[str, Any]) -> None:
        with self._spool_file.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(batch) + "\n")

    def drain(self) -> list[dict[str, Any]]:
        if not self._spool_file.exists():
            return []
        lines = self._spool_file.read_text(encoding="utf-8").splitlines()
        self._spool_file.unlink(missing_ok=True)
        items: list[dict[str, Any]] = []
        for line in lines:
            if line.strip():
                items.append(json.loads(line))
        return items
