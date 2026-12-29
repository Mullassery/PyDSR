"""Run a request across systems and keep evidence."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .connectors import DsrTask, SystemConnector
from .contract import ERASURE_EXCEPTIONS, DataSubjectRequest, SystemResult
from .erasure import ErasureRegistry
from .evidence import EvidenceLog, is_code

RESTRICTING = ("restriction", "objection")
# Stands in for what a system wrote when it is not a short code. It may hold
# personal data, so it is neither kept nor allowed to stop the request.
DETAIL_WITHHELD = "detail_withheld"


def restriction_scopes(req: DataSubjectRequest) -> list[str]:
    """``all`` for an Art. 18 restriction; the objection's scope (default
    ``direct_marketing``) for an Art. 21 objection."""
    if req.request_type == "restriction":
        return ["all"]
    return list(req.scope) or ["direct_marketing"]


class NotVerified(Exception):
    """The requester's identity has not been verified."""


class RequestClosed(Exception):
    """The request was rejected or is already complete."""


@dataclass
class RunReport:
    request_id: str
    status: str
    results: dict[str, SystemResult]
    exports: dict[str, object] = field(default_factory=dict)  # access/portability data, in memory only
    tombstoned: int = 0
    restricted: int = 0


class Orchestrator:
    def __init__(
        self,
        connectors: Mapping[str, SystemConnector],
        evidence: EvidenceLog,
        erasure: ErasureRegistry | None = None,
    ):
        self.connectors = connectors
        self.evidence = evidence
        self.erasure = erasure

    def _log(self, req: DataSubjectRequest, event: str, now: datetime, **kw) -> None:
        self.evidence.append(request_id=req.request_id, event=event, at=now, **kw)

    def _log_result(self, req: DataSubjectRequest, result: SystemResult, now: datetime) -> None:
        detail = result.exception_ground or result.detail
        if detail is not None and not is_code(detail):
            # Only a free-text "other:" ground gets here; the result keeps it.
            detail = f"other:{DETAIL_WITHHELD}"
        self._log(req, "system_result", now, system=result.system, outcome=result.outcome, detail=detail)

    def run(self, req: DataSubjectRequest, now: datetime | None = None) -> RunReport:
        """Dispatch the request to every system that has no final outcome yet.

        Safe to call again: systems that already finished are skipped, so a
        second run only retries failures and pending systems.
        """
        now = now or datetime.now(timezone.utc)
        if req.status == "rejected":
            raise RequestClosed(f"{req.request_id} was rejected")
        if req.verification_status != "verified":
            raise NotVerified(f"{req.request_id}: verify the requester before processing")
        for name in (req.request_id, *req.systems):
            # Checked before any system is called: these go into the evidence.
            if not is_code(name):
                raise ValueError("request_id and system names must be short codes")
        pending = req.pending_systems()
        if not pending:
            raise RequestClosed(f"{req.request_id} has no systems left to process")

        report = RunReport(req.request_id, req.status, req.results)
        if req.request_type == "erasure" and self.erasure is not None:
            # Tombstone first, so copies flowing back in during processing
            # are already suppressed.
            ids = {"subject_id": req.subject_id, **req.identifiers}
            report.tombstoned = self.erasure.add(ids, req.request_id, now)
            self._log(req, "tombstoned", now, count=len(ids))
        if req.request_type in RESTRICTING and self.erasure is not None:
            ids = {"subject_id": req.subject_id, **req.identifiers}
            report.restricted = self.erasure.restrict(ids, req.request_id, restriction_scopes(req), now)
            self._log(req, "restricted", now, count=len(ids))

        self._log(req, "dispatch", now, count=len(pending))
        for system in pending:
            previous = req.results.get(system)
            attempts = (previous.attempts + 1) if previous else 1
            connector = self.connectors.get(system)
            if connector is None:
                result = SystemResult(system, "failed", "no_connector", at=now, attempts=attempts)
            elif getattr(connector, "registry_only", False):
                if req.request_type not in ("erasure", *RESTRICTING):
                    result = SystemResult(system, "not_found", "registry_only", at=now, attempts=attempts)
                elif self.erasure is None:
                    result = SystemResult(system, "failed", "no_erasure_registry", at=now, attempts=attempts)
                elif req.request_type == "erasure":
                    result = self._confirm_erasure(req, system, connector, now, attempts)
                else:
                    result = SystemResult(system, "done", "restriction_registry", at=now, attempts=attempts)
            else:
                try:
                    answer = connector.handle(DsrTask.for_system(req, system))
                    result = self._result(system, answer, now, attempts)
                    if answer.get("data") is not None and result.outcome == "done":
                        report.exports[system] = answer["data"]
                except Exception as e:  # noqa: BLE001 - a connector must not stop the others
                    result = SystemResult(system, "failed", f"connector_error:{type(e).__name__}", at=now, attempts=attempts)
            req.results[system] = result
            self._log_result(req, result, now)

        req.refresh_status()
        report.status = req.status
        self._log(req, f"status:{req.status}", now)
        return report

    def _confirm_erasure(self, req: DataSubjectRequest, system: str, connector, now: datetime, attempts: int) -> SystemResult:
        """``done`` once a system that reads the registry has the tombstones."""
        confirm = getattr(connector, "confirm", None)
        if confirm is None:
            return SystemResult(system, "done", "erasure_registry", at=now, attempts=attempts)
        ids = {"subject_id": req.subject_id, **req.identifiers}
        try:
            answer = confirm({k: self.erasure.fingerprint(k, v) for k, v in ids.items() if v})
            return self._result(system, answer, now, attempts)
        except Exception as e:  # noqa: BLE001 - a connector must not stop the others
            return SystemResult(system, "failed", f"connector_error:{type(e).__name__}", at=now, attempts=attempts)

    def record_result(self, req: DataSubjectRequest, system: str, answer: dict, now: datetime | None = None) -> SystemResult:
        """Record an outcome a system reported later (after ``pending``)."""
        now = now or datetime.now(timezone.utc)
        if system not in req.systems:
            raise ValueError(f"{system!r} is not part of {req.request_id}")
        previous = req.results.get(system)
        result = self._result(system, answer, now, previous.attempts if previous else 1)
        req.results[system] = result
        self._log_result(req, result, now)
        req.refresh_status()
        self._log(req, f"status:{req.status}", now)
        return result

    @staticmethod
    def _result(system: str, answer: dict, now: datetime, attempts: int) -> SystemResult:
        outcome = answer.get("outcome")
        detail = answer.get("detail")
        if detail is not None and not is_code(detail):
            detail = DETAIL_WITHHELD
        ground = answer.get("exception_ground")
        if outcome == "exception" and ground not in ERASURE_EXCEPTIONS and not str(ground or "").startswith("other:"):
            return SystemResult(system, "failed", "exception_without_valid_ground", at=now, attempts=attempts)
        try:
            return SystemResult(system, outcome, detail, ground, now, attempts)
        except ValueError:
            return SystemResult(system, "failed", "invalid_outcome", at=now, attempts=attempts)
