import pytest
from conftest import KEY, T0, Fixed

from pydsr import (
    DataSubjectRequest,
    ErasureRegistry,
    EvidenceLog,
    NotVerified,
    Orchestrator,
    RequestClosed,
)


def test_erasure_across_systems_with_retry(erasure_request):
    erasure = ErasureRegistry(key=KEY)
    flaky = {"calls": 0}

    def squid(task):
        flaky["calls"] += 1
        return {"outcome": "failed", "detail": "http_503"} if flaky["calls"] == 1 else {"outcome": "done"}

    pch = Fixed({"outcome": "done"})
    connectors = {"PyCustomerHub": pch, "Squid-CRM": Fixed(squid), "PyReverseETL": Fixed({"outcome": "exception", "exception_ground": "legal_obligation", "detail": "invoice_records"})}
    ev = EvidenceLog()
    orch = Orchestrator(connectors, ev, erasure)

    first = orch.run(erasure_request, T0)
    assert first.status == "in_progress"
    assert erasure.is_erased("email", "ada@example.com") and erasure.is_erased("subject_id", "sub_12345")
    assert erasure_request.results["Squid-CRM"].outcome == "failed"
    task = pch.tasks[0].to_dict()
    assert task["schema"] == "dsr-task.v1" and task["identifiers"] == {"email": "Ada@Example.com"}

    second = orch.run(erasure_request, T0)
    assert second.status == "completed_with_exceptions"
    assert len(pch.tasks) == 1  # finished systems are not re-run
    assert erasure_request.results["Squid-CRM"].attempts == 2
    with pytest.raises(RequestClosed):
        orch.run(erasure_request, T0)

    assert ev.verify() == (True, None)
    blob = str(ev.entries())
    assert "Ada" not in blob and "example.com" not in blob


def test_unverified_and_rejected_are_not_processed(erasure_request):
    orch = Orchestrator({}, EvidenceLog())
    erasure_request.verify(False)
    with pytest.raises(NotVerified):
        orch.run(erasure_request)
    erasure_request.reject("identity could not be confirmed")
    with pytest.raises(RequestClosed):
        orch.run(erasure_request)


def test_bad_answers_become_failures(erasure_request):
    def boom(task):
        raise RuntimeError("down")

    connectors = {"PyCustomerHub": Fixed(boom), "Squid-CRM": Fixed({"outcome": "exception"}), "PyReverseETL": Fixed({"outcome": "maybe"})}
    Orchestrator(connectors, EvidenceLog()).run(erasure_request, T0)
    details = {s: r.detail for s, r in erasure_request.results.items()}
    assert details == {"PyCustomerHub": "connector_error:RuntimeError", "Squid-CRM": "exception_without_valid_ground", "PyReverseETL": "invalid_outcome"}


def test_access_exports_stay_out_of_evidence():
    req = DataSubjectRequest("access", "sub_1", T0, ["PyCustomerHub", "Voxora"], identifiers={"email": "a@b.co"})
    req.verify(True)
    ev = EvidenceLog()
    report = Orchestrator({"PyCustomerHub": Fixed({"outcome": "done", "data": {"email": "a@b.co"}}), "Voxora": Fixed({"outcome": "pending"})}, ev).run(req, T0)
    assert report.exports == {"PyCustomerHub": {"email": "a@b.co"}}
    assert req.status == "in_progress"
    Orchestrator({}, ev).record_result(req, "Voxora", {"outcome": "not_found"}, T0)
    assert req.status == "completed"
    assert "a@b.co" not in str(ev.entries())


def test_registry_only_systems(erasure_request):
    from pydsr import RegistryOnlyConnector

    connectors = {"PyCustomerHub": Fixed({"outcome": "done"}), "PyReverseETL": RegistryOnlyConnector()}
    erasure_request.systems = ["PyCustomerHub", "PyReverseETL"]
    without = Orchestrator(connectors, EvidenceLog(), None).run(erasure_request, T0)
    assert erasure_request.results["PyReverseETL"].detail == "no_erasure_registry"
    assert without.status == "in_progress"
    with_registry = Orchestrator(connectors, EvidenceLog(), ErasureRegistry(key=KEY)).run(erasure_request, T0)
    assert erasure_request.results["PyReverseETL"].outcome == "done"
    assert erasure_request.results["PyReverseETL"].detail == "erasure_registry"
    assert with_registry.status == "completed"


@pytest.mark.parametrize("detail", ["Deleted 3 rows, ok", "Gelöscht", "a@b.co", "x" * 200, "line\n", {"rows": 3}])
def test_free_text_from_one_system_does_not_stop_the_others(erasure_request, detail):
    systems = ("PyCustomerHub", "Squid-CRM", "PyReverseETL")
    connectors = {s: Fixed({"outcome": "done", "detail": detail}) for s in systems}
    ev = EvidenceLog()
    report = Orchestrator(connectors, ev, ErasureRegistry(key=KEY)).run(erasure_request, T0)
    assert report.status == "completed"
    assert [len(c.tasks) for c in connectors.values()] == [1, 1, 1]
    # It may hold personal data, so it is kept neither here nor in the evidence.
    assert {r.detail for r in erasure_request.results.values()} == {"detail_withheld"}
    assert [e["detail"] for e in ev.entries() if e["event"] == "system_result"] == ["detail_withheld"] * 3
    assert ev.verify() == (True, None)


def test_free_text_exception_ground_is_kept_out_of_evidence_only(erasure_request):
    ground = "other:court order, case 12 (Ada)"
    connectors = {s: Fixed({"outcome": "done"}) for s in ("Squid-CRM", "PyReverseETL")}
    connectors["PyCustomerHub"] = Fixed({"outcome": "exception", "exception_ground": ground})
    ev = EvidenceLog()
    report = Orchestrator(connectors, ev, ErasureRegistry(key=KEY)).run(erasure_request, T0)
    assert report.status == "completed_with_exceptions"
    assert erasure_request.results["PyCustomerHub"].exception_ground == ground
    assert "Ada" not in str(ev.entries())


def test_late_free_text_result_is_recorded(erasure_request):
    orch = Orchestrator({}, EvidenceLog())
    result = orch.record_result(erasure_request, "Squid-CRM", {"outcome": "done", "detail": "All gone!"}, T0)
    assert (result.outcome, result.detail) == ("done", "detail_withheld")


def test_unusable_system_name_is_refused_before_anything_is_called():
    req = DataSubjectRequest("erasure", "sub_1", T0, ["PyCustomerHub", "Café"])
    req.verify(True)
    hub = Fixed({"outcome": "done"})
    with pytest.raises(ValueError, match="short codes"):
        Orchestrator({"PyCustomerHub": hub}, EvidenceLog(), ErasureRegistry(key=KEY)).run(req, T0)
    assert hub.tasks == []
