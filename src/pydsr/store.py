"""SQLite store for requests.

The store holds identifiers and corrected values, because systems need
them to act. Protect it like any other personal-data store, and purge
closed requests under your own retention rule.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone

from .contract import DataSubjectRequest


class RequestStore:
    def __init__(self, path: str = ":memory:"):
        if path != ":memory:" and not path.startswith("file:"):
            # Create the file owner-only before SQLite opens it: it holds
            # identifiers and corrected personal data. SQLite gives its
            # journal and WAL files the same mode as the database.
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self.db = sqlite3.connect(path)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS requests ("
            " request_id TEXT PRIMARY KEY, status TEXT NOT NULL,"
            " deadline_at TEXT NOT NULL, body TEXT NOT NULL)"
        )
        self.db.commit()

    def save(self, req: DataSubjectRequest) -> None:
        self.db.execute(
            "INSERT INTO requests VALUES (?, ?, ?, ?) ON CONFLICT(request_id) DO UPDATE SET"
            " status = excluded.status, deadline_at = excluded.deadline_at, body = excluded.body",
            (req.request_id, req.status, req.deadline_at.isoformat(), json.dumps(req.to_dict())),
        )
        self.db.commit()

    def get(self, request_id: str) -> DataSubjectRequest:
        row = self.db.execute("SELECT body FROM requests WHERE request_id = ?", (request_id,)).fetchone()
        if row is None:
            raise KeyError(request_id)
        return DataSubjectRequest.from_dict(json.loads(row[0]))

    def all(self) -> list[DataSubjectRequest]:
        return [DataSubjectRequest.from_dict(json.loads(b)) for (b,) in self.db.execute("SELECT body FROM requests ORDER BY deadline_at")]

    def overdue(self, now: datetime | None = None) -> list[DataSubjectRequest]:
        now = now or datetime.now(timezone.utc)
        return [r for r in self.all() if r.overdue(now)]
