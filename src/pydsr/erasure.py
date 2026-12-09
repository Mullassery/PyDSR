"""Erasure registry: tombstones that stop erased people reappearing.

Deleting a person from one system is not enough when other systems copy
data back in: a warehouse refresh, a reverse-ETL replay, an old
dead-letter queue or a CRM import can all recreate them. Every system that
imports personal data checks the registry before writing.

Tombstones hold keyed fingerprints, not identifiers:
``HMAC-SHA256(key, "<kind>:<normalised value>")`` as lowercase hex. Any
system that knows the key can compute the same fingerprint (Rust, SQL,
anything), so the registry can be exported as a plain list of hashes.
Without the key the fingerprints cannot be reversed by guessing common
emails.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import sqlite3
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Callable

KEY_ENV = "PYDSR_ERASURE_KEY"


def load_key(key: bytes | str | None = None) -> bytes:
    key = key if key is not None else os.environ.get(KEY_ENV)
    if not key:
        raise ValueError(f"an erasure key is required (pass key= or set {KEY_ENV})")
    key = key.encode() if isinstance(key, str) else key
    if len(key) < 16:
        raise ValueError("the erasure key must be at least 16 bytes")
    return key


def normalise(kind: str, value: str) -> str:
    value = str(value).strip()
    if kind == "email":
        return value.lower()
    if kind == "phone":
        return ("+" if value.startswith("+") else "") + re.sub(r"\D", "", value)
    return value


def fingerprint(key: bytes, kind: str, value: str) -> str:
    msg = f"{kind}:{normalise(kind, value)}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


class ErasureRegistry:
    def __init__(self, path: str = ":memory:", key: bytes | str | None = None):
        self.key = load_key(key)
        self.db = sqlite3.connect(path)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS tombstones ("
            " fingerprint TEXT PRIMARY KEY, kind TEXT NOT NULL,"
            " request_id TEXT NOT NULL, created_at TEXT NOT NULL)"
        )
        # Art. 18 restrictions and Art. 21 objections, by the same keyed
        # fingerprints. Active while lifted_at is NULL.
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS restrictions ("
            " fingerprint TEXT NOT NULL, kind TEXT NOT NULL, scope TEXT NOT NULL,"
            " request_id TEXT NOT NULL, created_at TEXT NOT NULL, lifted_at TEXT,"
            " PRIMARY KEY (fingerprint, scope))"
        )
        self.db.commit()

    def fingerprint(self, kind: str, value: str) -> str:
        return fingerprint(self.key, kind, value)

    def add(self, identifiers: Mapping[str, str], request_id: str, now: datetime | None = None) -> int:
        """Tombstone each identifier. Returns how many were new."""
        at = (now or datetime.now(timezone.utc)).isoformat()
        before = self.count()
        self.db.executemany(
            "INSERT OR IGNORE INTO tombstones VALUES (?, ?, ?, ?)",
            [(self.fingerprint(k, v), k, request_id, at) for k, v in identifiers.items() if v],
        )
        self.db.commit()
        return self.count() - before

    def is_erased(self, kind: str, value: str) -> bool:
        return self.contains(self.fingerprint(kind, value))

    def contains(self, fp: str) -> bool:
        return self.db.execute("SELECT 1 FROM tombstones WHERE fingerprint = ?", (fp,)).fetchone() is not None

    def any_erased(self, identifiers: Mapping[str, str]) -> bool:
        return any(self.is_erased(k, v) for k, v in identifiers.items() if v)

    def filter(self, records: Iterable, identify: Callable[[object], Mapping[str, str]]) -> tuple[list, int]:
        """Drop records whose identifiers are tombstoned. Returns (kept, dropped)."""
        kept, dropped = [], 0
        for r in records:
            if self.any_erased(identify(r)):
                dropped += 1
            else:
                kept.append(r)
        return kept, dropped

    def release(self, kind: str, value: str) -> bool:
        """Remove a tombstone, e.g. when the person starts a new relationship
        and asks to be a customer again. Returns whether one existed."""
        cur = self.db.execute("DELETE FROM tombstones WHERE fingerprint = ?", (self.fingerprint(kind, value),))
        self.db.commit()
        return cur.rowcount > 0

    def count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM tombstones").fetchone()[0]

    def export(self) -> list[dict]:
        """Fingerprints for distribution to systems that check locally."""
        rows = self.db.execute("SELECT fingerprint, kind, created_at FROM tombstones ORDER BY created_at, fingerprint")
        return [{"fingerprint": f, "kind": k, "created_at": c} for f, k, c in rows]

    # ---- restrictions (Art. 18) and objections (Art. 21) -------------------
    def restrict(
        self,
        identifiers: Mapping[str, str],
        request_id: str,
        scopes: Iterable[str] = ("all",),
        now: datetime | None = None,
    ) -> int:
        """Record a restriction for each identifier and scope (``all`` for
        Art. 18, e.g. ``direct_marketing`` for an objection). Re-restricting
        after a lift starts a new active entry. Returns how many are active
        that were not before."""
        at = (now or datetime.now(timezone.utc)).isoformat()
        before = self.active_restrictions()
        self.db.executemany(
            "INSERT INTO restrictions VALUES (?, ?, ?, ?, ?, NULL)"
            " ON CONFLICT(fingerprint, scope) DO UPDATE SET"
            " request_id = excluded.request_id, created_at = excluded.created_at, lifted_at = NULL"
            " WHERE restrictions.lifted_at IS NOT NULL",
            [(self.fingerprint(k, v), k, scope, request_id, at) for k, v in identifiers.items() if v for scope in scopes],
        )
        self.db.commit()
        return self.active_restrictions() - before

    def is_restricted(self, kind: str, value: str, scope: str | None = None) -> bool:
        """Whether an active restriction covers the identifier (any scope, or
        the given one; ``all`` covers every scope)."""
        fp = self.fingerprint(kind, value)
        if scope is None:
            sql, params = "SELECT 1 FROM restrictions WHERE fingerprint = ? AND lifted_at IS NULL", (fp,)
        else:
            sql = "SELECT 1 FROM restrictions WHERE fingerprint = ? AND lifted_at IS NULL AND scope IN ('all', ?)"
            params = (fp, scope)
        return self.db.execute(sql, params).fetchone() is not None

    def any_restricted(self, identifiers: Mapping[str, str], scope: str | None = None) -> bool:
        return any(self.is_restricted(k, v, scope) for k, v in identifiers.items() if v)

    def lift(self, kind: str, value: str, now: datetime | None = None, scope: str | None = None) -> int:
        """Lift active restrictions (Art. 18(3): tell the person before you
        do). Kept as history with ``lifted_at``. Returns how many were lifted."""
        at = (now or datetime.now(timezone.utc)).isoformat()
        fp = self.fingerprint(kind, value)
        if scope is None:
            cur = self.db.execute("UPDATE restrictions SET lifted_at = ? WHERE fingerprint = ? AND lifted_at IS NULL", (at, fp))
        else:
            cur = self.db.execute(
                "UPDATE restrictions SET lifted_at = ? WHERE fingerprint = ? AND scope = ? AND lifted_at IS NULL", (at, fp, scope)
            )
        self.db.commit()
        return cur.rowcount

    def active_restrictions(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM restrictions WHERE lifted_at IS NULL").fetchone()[0]

    def export_restrictions(self) -> list[dict]:
        """Active restrictions as fingerprints, for systems that check locally."""
        rows = self.db.execute(
            "SELECT fingerprint, kind, scope, created_at FROM restrictions WHERE lifted_at IS NULL ORDER BY created_at, fingerprint, scope"
        )
        return [{"fingerprint": f, "kind": k, "scope": sc, "created_at": c} for f, k, sc, c in rows]
