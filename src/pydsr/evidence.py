"""Hash-chained evidence log.

Every step of a request is appended as one JSON line whose hash covers the
previous line's hash, so edits and deletions are detectable. A file log also
keeps its entry count and latest hash in a ``<log>.head`` file, so removing
entries from the end is detected too; :meth:`EvidenceLog.head` returns that
anchor for copying somewhere the log's writer cannot change. Appends hold an
exclusive file lock, so concurrent writers cannot fork the chain. The log holds
request ids, systems, outcomes and short codes only: never identifiers,
names or exported data. Its retention is the controller's decision.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
_CODE = re.compile(r"[A-Za-z0-9_.:\-/ ]{0,120}")
_FIELDS = ("request_id", "event", "system", "outcome", "detail", "count")


def is_code(value: object) -> bool:
    """Whether a text is a short code the evidence log accepts."""
    return isinstance(value, str) and _CODE.fullmatch(value) is not None


try:  # POSIX
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]


@contextmanager
def _locked(path: Path):
    """Hold an exclusive lock on ``path`` (a sidecar lock file) while appending."""
    with open(str(path) + ".lock", "a") as lock:
        if fcntl is not None:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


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
        if self.path is None:
            return self._append(self._lines(), request_id, event, at, fields)
        with _locked(self.path):
            return self._append(self._lines(), request_id, event, at, fields)

    def _append(self, lines: list[dict], request_id: str, event: str, at: datetime | None, fields: dict) -> dict:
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
                f.flush()
                os.fsync(f.fileno())
            self._write_head(entry["seq"], entry["hash"])
        return entry

    @property
    def _head_path(self) -> Path | None:
        return None if self.path is None else Path(str(self.path) + ".head")

    def _write_head(self, count: int, head: str) -> None:
        assert self._head_path is not None
        tmp = Path(str(self._head_path) + ".tmp")
        tmp.write_text(json.dumps({"count": count, "hash": head}) + "\n")
        os.replace(tmp, self._head_path)

    def head(self) -> dict:
        """``{"count": n, "hash": h}`` of the latest entry, for external anchoring."""
        lines = self._lines()
        return {"count": len(lines), "hash": lines[-1]["hash"] if lines else GENESIS}

    def entries(self, request_id: str | None = None) -> list[dict]:
        return [e for e in self._lines() if request_id is None or e["request_id"] == request_id]

    def verify(self, expected: dict | None = None) -> tuple[bool, int | None]:
        """(True, None) if the chain is intact, else (False, first bad seq).

        Besides the links between entries, the end of the chain is checked
        against ``expected`` (a :meth:`head` value kept elsewhere) or, for a
        file log, against its ``.head`` file, so entries deleted from the end
        are reported with the first missing seq.
        """
        lines = self._lines()
        prev = GENESIS
        for i, e in enumerate(lines, start=1):
            body = {k: v for k, v in e.items() if k != "hash"}
            if e.get("seq") != i or e.get("prev") != prev or _digest(prev, body) != e.get("hash"):
                return False, i
            prev = e["hash"]
        anchor = expected
        if anchor is None and self._head_path is not None and self._head_path.exists():
            try:
                anchor = json.loads(self._head_path.read_text())
            except ValueError:
                return False, len(lines) + 1
        if anchor is not None:
            count = anchor.get("count")
            if not isinstance(count, int) or count < 0 or count > len(lines):
                # Entries the anchor vouches for are gone from the end.
                return False, len(lines) + 1
            # The head may lag behind the log (a crash between the two
            # writes), but the entry it names must still be there unchanged.
            at_count = lines[count - 1]["hash"] if count else GENESIS
            if anchor.get("hash") != at_count:
                return False, max(count, 1)
        return True, None
