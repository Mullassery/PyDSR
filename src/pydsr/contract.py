"""The DataSubjectRequest contract (``dsr.v1``).

One request, many systems. Each system reports its own outcome; the
request is complete only when every system has a final outcome.

Deadlines follow Art. 12(3): one month from receipt, extendable by up to
two further months where necessary. The extension needs a reason and must
be decided (and the subject told) within the first month.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

REQUEST_TYPES = {
    "access": "Art. 15 right of access",
    "rectification": "Art. 16 right to rectification",
    "erasure": "Art. 17 right to erasure",
    "restriction": "Art. 18 right to restriction",
    "portability": "Art. 20 right to data portability",
    "objection": "Art. 21 right to object",
    "automated_decision_review": "Art. 22 human review of an automated decision",
}

STATUSES = ("received", "in_progress", "completed", "completed_with_exceptions", "rejected")
VERIFICATION = ("pending", "verified", "failed")

# Outcomes a system reports for its part of the request.
OUTCOMES = {
    "done": "Carried out",
    "not_found": "The system holds no data for this subject",
    "exception": "Not carried out, on a documented legal ground",
    "restricted": "Processing restricted instead of erased",
    "pending": "Accepted; the system will report its outcome later",
    "failed": "Could not be carried out; will be retried",
}
FINAL_OUTCOMES = frozenset({"done", "not_found", "exception", "restricted"})

# Art. 17(3) grounds on which erasure may be refused.
ERASURE_EXCEPTIONS = {
    "freedom_of_expression": "Art. 17(3)(a)",
    "legal_obligation": "Art. 17(3)(b)",
    "public_interest_health": "Art. 17(3)(c)",
    "archiving_research": "Art. 17(3)(d)",
    "legal_claims": "Art. 17(3)(e)",
}


def _utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def iso(dt: datetime | None) -> str | None:
    return _utc(dt).isoformat().replace("+00:00", "Z") if dt else None


def parse_time(text: str | None) -> datetime | None:
    return _utc(datetime.fromisoformat(text.replace("Z", "+00:00"))) if text else None


def add_months(start: datetime, months: int) -> datetime:
    """Calendar months; a day past the end of the target month clamps to its last day."""
    index = start.month - 1 + months
    year, month = start.year + index // 12, index % 12 + 1
    for day in range(start.day, 0, -1):
        try:
            return start.replace(year=year, month=month, day=day)
        except ValueError:
            continue
    raise AssertionError("unreachable")


@dataclass
class SystemResult:
    system: str
    outcome: str
    detail: str | None = None  # a code, never personal data
    exception_ground: str | None = None
    at: datetime | None = None
    attempts: int = 1

    def __post_init__(self):
        if self.outcome not in OUTCOMES:
            raise ValueError(f"unknown outcome {self.outcome!r}")
        if self.outcome == "exception" and not self.exception_ground:
            raise ValueError("an exception outcome needs exception_ground")

    @property
    def final(self) -> bool:
        return self.outcome in FINAL_OUTCOMES

    def to_dict(self) -> dict:
        return {
            "system": self.system,
            "outcome": self.outcome,
            "detail": self.detail,
            "exception_ground": self.exception_ground,
            "at": iso(self.at),
            "attempts": self.attempts,
        }

    @classmethod
    def from_dict(cls, d: dict) -> SystemResult:
        return cls(d["system"], d["outcome"], d.get("detail"), d.get("exception_ground"), parse_time(d.get("at")), int(d.get("attempts", 1)))


@dataclass
class DataSubjectRequest:
    request_type: str
    subject_id: str
    received_at: datetime
    systems: list[str]
    jurisdiction: str = "EU"
    identifiers: dict[str, str] = field(default_factory=dict)
    request_id: str = field(default_factory=lambda: f"dsr_{uuid.uuid4().hex[:12]}")
    status: str = "received"
    verification_status: str = "pending"
    deadline_at: datetime | None = None
    extension_reason: str | None = None
    extended_at: datetime | None = None
    rejection_reason: str | None = None
    rectification: dict = field(default_factory=dict)  # field -> corrected value
    scope: list[str] = field(default_factory=list)  # e.g. purposes for objection
    results: dict[str, SystemResult] = field(default_factory=dict)

    def __post_init__(self):
        if self.request_type not in REQUEST_TYPES:
            raise ValueError(f"unknown request_type {self.request_type!r}; one of {sorted(REQUEST_TYPES)}")
        if self.status not in STATUSES:
            raise ValueError(f"unknown status {self.status!r}")
        if self.verification_status not in VERIFICATION:
            raise ValueError(f"unknown verification_status {self.verification_status!r}")
        if not self.subject_id:
            raise ValueError("subject_id is required")
        if not self.systems:
            raise ValueError("at least one system is required")
        self.received_at = _utc(self.received_at)
        if self.deadline_at is None:
            self.deadline_at = add_months(self.received_at, 1)
        if self.request_type == "rectification" and not self.rectification:
            raise ValueError("a rectification request needs the corrected values")

    # ---- lifecycle --------------------------------------------------
    @property
    def original_deadline(self) -> datetime:
        return add_months(self.received_at, 1)

    def extend(self, months: int, reason: str, now: datetime | None = None) -> None:
        now = _utc(now or datetime.now(timezone.utc))
        if self.extension_reason:
            raise ValueError("the deadline has already been extended")
        if months not in (1, 2):
            raise ValueError("an extension is one or two further months")
        if not reason.strip():
            raise ValueError("an extension needs a reason")
        if now > self.original_deadline:
            raise ValueError("an extension must be decided within the first month")
        self.deadline_at = add_months(self.received_at, 1 + months)
        self.extension_reason = reason
        self.extended_at = now

    def verify(self, ok: bool) -> None:
        self.verification_status = "verified" if ok else "failed"

    def reject(self, reason: str) -> None:
        if not reason.strip():
            raise ValueError("a rejection needs a reason (Art. 12(4))")
        self.status = "rejected"
        self.rejection_reason = reason

    def pending_systems(self) -> list[str]:
        return [s for s in self.systems if s not in self.results or not self.results[s].final]

    def refresh_status(self) -> None:
        if self.status == "rejected":
            return
        if self.pending_systems():
            self.status = "in_progress" if self.results else self.status
            return
        exceptional = any(r.outcome in ("exception", "restricted") for r in self.results.values())
        if self.request_type == "restriction":
            exceptional = any(r.outcome == "exception" for r in self.results.values())
        self.status = "completed_with_exceptions" if exceptional else "completed"

    def overdue(self, now: datetime | None = None) -> bool:
        now = _utc(now or datetime.now(timezone.utc))
        return self.status in ("received", "in_progress") and now > self.deadline_at

    # ---- serialisation ----------------------------------------------
    def to_dict(self, *, include_identifiers: bool = True) -> dict:
        out = {
            "schema": "dsr.v1",
            "request_id": self.request_id,
            "subject_id": self.subject_id,
            "request_type": self.request_type,
            "status": self.status,
            "received_at": iso(self.received_at),
            "verification_status": self.verification_status,
            "jurisdiction": self.jurisdiction,
            "deadline_at": iso(self.deadline_at),
            "extension_reason": self.extension_reason,
            "extended_at": iso(self.extended_at),
            "rejection_reason": self.rejection_reason,
            "systems": list(self.systems),
            "scope": list(self.scope),
            "results": {k: v.to_dict() for k, v in self.results.items()},
        }
        if include_identifiers:
            out["identifiers"] = dict(self.identifiers)
            out["rectification"] = dict(self.rectification)
        return out

    @classmethod
    def from_dict(cls, d: dict) -> DataSubjectRequest:
        if d.get("schema", "dsr.v1") != "dsr.v1":
            raise ValueError(f"unsupported schema {d.get('schema')!r}")
        req = cls(
            request_type=d["request_type"],
            subject_id=d["subject_id"],
            received_at=parse_time(d["received_at"]),
            systems=list(d["systems"]),
            jurisdiction=d.get("jurisdiction", "EU"),
            identifiers=dict(d.get("identifiers") or {}),
            request_id=d.get("request_id") or f"dsr_{uuid.uuid4().hex[:12]}",
            status=d.get("status", "received"),
            verification_status=d.get("verification_status", "pending"),
            deadline_at=parse_time(d.get("deadline_at")),
            extension_reason=d.get("extension_reason"),
            extended_at=parse_time(d.get("extended_at")),
            rejection_reason=d.get("rejection_reason"),
            rectification=dict(d.get("rectification") or {}),
            scope=list(d.get("scope") or []),
        )
        req.results = {k: SystemResult.from_dict(v) for k, v in (d.get("results") or {}).items()}
        return req
