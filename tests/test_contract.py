from datetime import datetime, timezone

import pytest
from conftest import T0

from pydsr import DataSubjectRequest, SystemResult, add_months


def test_deadline_is_one_calendar_month(erasure_request):
    assert erasure_request.deadline_at == datetime(2027, 1, 7, 10, tzinfo=timezone.utc)
    jan31 = datetime(2027, 1, 31, tzinfo=timezone.utc)
    assert add_months(jan31, 1) == datetime(2027, 2, 28, tzinfo=timezone.utc)


def test_extension_rules(erasure_request):
    with pytest.raises(ValueError, match="reason"):
        erasure_request.extend(2, " ", now=T0)
    with pytest.raises(ValueError, match="one or two"):
        erasure_request.extend(3, "complex", now=T0)
    with pytest.raises(ValueError, match="first month"):
        erasure_request.extend(1, "complex", now=datetime(2027, 1, 8, tzinfo=timezone.utc))
    erasure_request.extend(2, "many systems", now=T0)
    assert erasure_request.deadline_at == datetime(2027, 3, 7, 10, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="already"):
        erasure_request.extend(1, "again", now=T0)


def test_validation():
    with pytest.raises(ValueError, match="request_type"):
        DataSubjectRequest("forget", "s", T0, ["A"])
    with pytest.raises(ValueError, match="system"):
        DataSubjectRequest("erasure", "s", T0, [])
    with pytest.raises(ValueError, match="corrected"):
        DataSubjectRequest("rectification", "s", T0, ["A"])
    with pytest.raises(ValueError, match="exception_ground"):
        SystemResult("A", "exception")


def test_status_rollup(erasure_request):
    r = erasure_request
    r.results["PyCustomerHub"] = SystemResult("PyCustomerHub", "done")
    r.refresh_status()
    assert r.status == "in_progress" and r.pending_systems() == ["Squid-CRM", "PyReverseETL"]
    r.results["Squid-CRM"] = SystemResult("Squid-CRM", "not_found")
    r.results["PyReverseETL"] = SystemResult("PyReverseETL", "done")
    r.refresh_status()
    assert r.status == "completed"
    r.results["Squid-CRM"] = SystemResult("Squid-CRM", "exception", exception_ground="legal_obligation")
    r.refresh_status()
    assert r.status == "completed_with_exceptions"


def test_overdue_and_round_trip(erasure_request):
    assert not erasure_request.overdue(T0)
    assert erasure_request.overdue(datetime(2027, 1, 8, tzinfo=timezone.utc))
    data = erasure_request.to_dict()
    assert data["deadline_at"] == "2027-01-07T10:00:00Z"
    assert DataSubjectRequest.from_dict(data).to_dict() == data
    assert "identifiers" not in erasure_request.to_dict(include_identifiers=False)
