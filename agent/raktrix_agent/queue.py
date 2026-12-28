"""Local JSONL disk retry queue for resilient outbound agent communication."""

import json
import os
import tempfile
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

    def pending(self) -> list[dict[str, Any]]:
        """Read spooled batches without removing them from disk."""
        if not self._spool_file.exists():
            return []
        try:
            lines = self._spool_file.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        items: list[dict[str, Any]] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                items.append(item)
        return items

    def replace(self, batches: list[dict[str, Any]]) -> None:
        """Atomically replace the spool contents with the supplied batches."""
        if not batches:
            self.clear()
            return
        self._spool_file.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=".pending_",
            suffix=".tmp",
            dir=self._spool_file.parent,
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                for batch in batches:
                    handle.write(json.dumps(batch) + "\n")
            os.replace(tmp_name, self._spool_file)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def clear(self) -> None:
        self._spool_file.unlink(missing_ok=True)

    def drain(self) -> list[dict[str, Any]]:
        """Return and remove all spooled batches (legacy destructive API)."""
        items = self.pending()
        self.clear()
        return items
