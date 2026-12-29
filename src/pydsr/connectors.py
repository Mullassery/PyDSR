"""How a request reaches each system.

Each system acts on its own data. PyDSR sends it a ``dsr-task.v1`` and the
system answers with its outcome. A connector is anything with
``handle(task) -> dict``; the dict has ``outcome`` and optionally
``detail``, ``exception_ground`` and, for access and portability,
``data``.

``HttpConnector`` posts the task as JSON signed with HMAC-SHA256. The
receiving system checks the signature with ``verify_signature``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Protocol

from .contract import DataSubjectRequest, iso

SIGNATURE_HEADER = "X-DSR-Signature"


@dataclass
class DsrTask:
    request_id: str
    system: str
    request_type: str
    subject_id: str
    identifiers: dict[str, str] = field(default_factory=dict)
    rectification: dict = field(default_factory=dict)
    scope: list[str] = field(default_factory=list)
    jurisdiction: str = "EU"
    deadline_at: str | None = None
    task_id: str = field(default_factory=lambda: f"task_{uuid.uuid4().hex[:12]}")

    @classmethod
    def for_system(cls, req: DataSubjectRequest, system: str) -> DsrTask:
        return cls(
            request_id=req.request_id,
            system=system,
            request_type=req.request_type,
            subject_id=req.subject_id,
            identifiers=dict(req.identifiers),
            rectification=dict(req.rectification),
            scope=list(req.scope),
            jurisdiction=req.jurisdiction,
            deadline_at=iso(req.deadline_at),
        )

    def to_dict(self) -> dict:
        return {
            "schema": "dsr-task.v1",
            "task_id": self.task_id,
            "request_id": self.request_id,
            "system": self.system,
            "request_type": self.request_type,
            "subject_id": self.subject_id,
            "identifiers": self.identifiers,
            "rectification": self.rectification,
            "scope": self.scope,
            "jurisdiction": self.jurisdiction,
            "deadline_at": self.deadline_at,
        }


class SystemConnector(Protocol):
    def handle(self, task: DsrTask) -> dict: ...


class RegistryOnlyConnector:
    """A system that honours erasure by reading the erasure registry instead
    of receiving tasks (PyReverseETL, PyTagShield).

    The orchestrator answers for it: an erasure is ``done`` once the request
    is tombstoned in the registry, and ``failed`` when the run had no
    registry. Other request types are ``not_found``: such a system keeps no
    store of its own to search.

    That is right for a system that opens the registry itself. One that works
    from an exported copy (PyTagShield) goes on accepting the person's data
    until the copy is refreshed. Give its ``confirm_url``, one per instance if
    several run, and the erasure stays ``pending`` until each of them says it
    has loaded the person's fingerprints.
    """

    registry_only = True

    def __init__(self, confirm_url: str | Iterable[str] = (), token: str | None = None, timeout: float = 30.0):
        self.confirm_urls = [confirm_url] if isinstance(confirm_url, str) else list(confirm_url)
        for url in self.confirm_urls:
            _require_https(url)
        self.token = token
        self.timeout = timeout

    def confirm(self, fingerprints: Mapping[str, str]) -> dict:
        """The outcome of an erasure, given its tombstones by identifier kind."""
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        body = json.dumps({"fingerprints": sorted(fingerprints.values())}).encode()
        waiting = None
        for url in self.confirm_urls:
            _, raw, failure = _post(url, body, headers, self.timeout)
            if failure:
                return failure
            try:
                answer = json.loads(raw)
                loaded, kinds = answer["loaded"], answer["identifiers"]
            except (ValueError, KeyError, TypeError):
                return {"outcome": "failed", "detail": "bad_response"}
            if not isinstance(loaded, bool) or not isinstance(kinds, list):
                return {"outcome": "failed", "detail": "bad_response"}
            if not set(fingerprints) & {k for k in kinds if isinstance(k, str)}:
                # It has the list but looks for none of this person's
                # identifiers, so it would not recognise them.
                return {"outcome": "failed", "detail": "no_checked_identifier"}
            if not loaded:
                waiting = {"outcome": "pending", "detail": "erasure_list_not_loaded"}
        return waiting or {"outcome": "done", "detail": "erasure_list_loaded" if self.confirm_urls else "erasure_registry"}

    def handle(self, task: DsrTask) -> dict:  # pragma: no cover - the orchestrator answers instead
        raise RuntimeError("RegistryOnlyConnector is answered by the orchestrator")


def sign(secret: bytes, body: bytes, timestamp: int | None = None) -> str:
    t = int(time.time()) if timestamp is None else timestamp
    mac = hmac.new(secret, f"{t}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={t},v1={mac}"


def verify_signature(secret: bytes, header: str, body: bytes, *, now: int | None = None, tolerance: int = 300) -> bool:
    """Check an ``X-DSR-Signature`` header. Rejects stale timestamps."""
    try:
        parts = dict(p.split("=", 1) for p in header.split(","))
        t = int(parts["t"])
        given = parts["v1"]
    except (KeyError, ValueError):
        return False
    now = int(time.time()) if now is None else now
    if abs(now - t) > tolerance:
        return False
    expected = hmac.new(secret, f"{t}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, given)


_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _allowed_url(url: str) -> bool:
    """https anywhere; plain http only when the host *is* the local machine.

    The host is compared exactly after parsing, so look-alikes such as
    ``http://localhost.evil.example`` or ``http://localhost@evil.example``
    are refused.
    """
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError:
        return False
    if not host:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and host in _LOOPBACK_HOSTS


def _require_https(url: str) -> None:
    if not _allowed_url(url):
        raise ValueError("DSR tasks carry personal data: use https (plain http only to localhost)")


def _post(url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, bytes, dict | None]:
    """Status, body, and the outcome to report if the request failed."""
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(), None
    except urllib.error.HTTPError as e:
        return e.code, b"", {"outcome": "failed", "detail": f"http_{e.code}"}
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return 0, b"", {"outcome": "failed", "detail": f"unreachable:{type(e).__name__}"}


class HttpConnector:
    def __init__(self, url: str, secret: bytes | str, timeout: float = 30.0):
        _require_https(url)
        self.url = url
        self.secret = secret.encode() if isinstance(secret, str) else secret
        self.timeout = timeout

    def handle(self, task: DsrTask) -> dict:
        body = json.dumps(task.to_dict(), separators=(",", ":")).encode()
        headers = {"Content-Type": "application/json", SIGNATURE_HEADER: sign(self.secret, body)}
        status, raw, failure = _post(self.url, body, headers, self.timeout)
        if failure:
            return failure
        if status == 202 and not raw.strip():
            return {"outcome": "pending", "detail": "accepted"}
        try:
            data = json.loads(raw)
        except ValueError:
            return {"outcome": "failed", "detail": "bad_response"}
        if not isinstance(data, dict) or "outcome" not in data:
            return {"outcome": "failed", "detail": "bad_response"}
        return data
