from __future__ import annotations

import getpass
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._operator = self._detect_operator()

    @staticmethod
    def _detect_operator() -> str:
        try:
            return getpass.getuser()
        except Exception:
            return "unknown"

    def record(
        self,
        action: str,
        target: str,
        outcome: str,
        detail: dict | None = None,
    ) -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "operator": self._operator,
            "pid": os.getpid(),
            "action": action,
            "target": target,
            "outcome": outcome,
            "detail": detail or {},
        }
        line = json.dumps(entry, ensure_ascii=False)
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")

    def read_entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        entries = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                entries.append(json.loads(line))
        return entries
