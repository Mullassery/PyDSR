"""Hash-chained evidence log.

Every step of a request is appended as one JSON line whose hash covers the
previous line's hash, so edits and deletions are detectable. The log holds
request ids, systems, outcomes and short codes only: never identifiers,
names or exported data. Its retention is the controller's decision.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
_CODE = re.compile(r"[A-Za-z0-9_.:\-/ ]{0,120}")
_FIELDS = ("request_id", "event", "system", "outcome", "detail", "count")


def is_code(value: object) -> bool:
    """Whether a text is a short code the evidence log accepts."""
    return isinstance(value, str) and _CODE.fullmatch(value) is not None


def _digest(prev: str, body: dict) -> str:
    payload = prev + json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


class EvidenceLog:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self._memory: list[dict] = []

    def _lines(self) -> list[dict]:
        if self.path is None:
            return list(self._memory)
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text().splitlines() if line.strip()]

    def append(self, *, request_id: str, event: str, at: datetime | None = None, **fields) -> dict:
        unknown = set(fields) - set(_FIELDS)
        if unknown:
            raise ValueError(f"evidence fields not allowed: {sorted(unknown)}")
        for name, value in (("event", event), *fields.items()):
            if isinstance(value, str) and not is_code(value):
                raise ValueError(f"evidence {name} must be a short code, not free text or personal data")
        lines = self._lines()
        prev = lines[-1]["hash"] if lines else GENESIS
        body = {
            "seq": len(lines) + 1,
            "at": (at or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "request_id": request_id,
            "event": event,
            **{k: v for k, v in fields.items() if v is not None},
            "prev": prev,
        }
        entry = {**body, "hash": _digest(prev, body)}
        if self.path is None:
            self._memory.append(entry)
        else:
            with self.path.open("a") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def entries(self, request_id: str | None = None) -> list[dict]:
        return [e for e in self._lines() if request_id is None or e["request_id"] == request_id]

    def verify(self) -> tuple[bool, int | None]:
        """(True, None) if the chain is intact, else (False, first bad seq)."""
        prev = GENESIS
        for i, e in enumerate(self._lines(), start=1):
            body = {k: v for k, v in e.items() if k != "hash"}
            if e.get("seq") != i or e.get("prev") != prev or _digest(prev, body) != e.get("hash"):
                return False, i
            prev = e["hash"]
        return True, None
