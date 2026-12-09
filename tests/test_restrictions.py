import json

from conftest import KEY, T0, Fixed

from pydsr import (
    DataSubjectRequest,
    ErasureRegistry,
    EvidenceLog,
    Orchestrator,
    RegistryOnlyConnector,
)
from pydsr.cli import main


def test_restrict_scopes_lift_and_export(tmp_path):
    reg = ErasureRegistry(str(tmp_path / "e.db"), key=KEY)
    assert reg.restrict({"email": "Ada@Example.com"}, "dsr_1", ["all"], T0) == 1
    assert reg.restrict({"email": "ada@example.com"}, "dsr_2", ["all"], T0) == 0  # already active
    assert reg.restrict({"email": "bob@example.com"}, "dsr_3", ["direct_marketing"], T0) == 1
    assert reg.is_restricted("email", "ADA@example.com")
    assert reg.is_restricted("email", "ada@example.com", "direct_marketing")  # all covers every scope
    assert reg.is_restricted("email", "bob@example.com", "direct_marketing")
    assert not reg.is_restricted("email", "bob@example.com", "analytics")
    exported = reg.export_restrictions()
    assert {e["scope"] for e in exported} == {"all", "direct_marketing"}
    assert "ada" not in json.dumps(exported).lower()

    assert reg.lift("email", "ada@example.com", T0) == 1
    assert not reg.is_restricted("email", "ada@example.com")
    assert len(reg.export_restrictions()) == 1
    # restricting again after a lift starts a new active entry
    assert reg.restrict({"email": "ada@example.com"}, "dsr_4", ["all"], T0) == 1
    # restrictions and tombstones are separate
    assert not reg.is_erased("email", "ada@example.com")


def test_orchestrator_records_restrictions_for_registry_only_systems():
    reg = ErasureRegistry(key=KEY)
    req = DataSubjectRequest(
        request_type="objection",
        subject_id="sub_9",
        identifiers={"email": "eve@example.com"},
        systems=["Squid-CRM", "PyReverseETL"],
        received_at=T0,
    )
    req.verify(True)
    report = Orchestrator({"Squid-CRM": Fixed({"outcome": "done"}), "PyReverseETL": RegistryOnlyConnector()}, EvidenceLog(), reg).run(req, T0)
    assert report.restricted == 2  # subject_id and email, scope direct_marketing
    assert reg.is_restricted("email", "eve@example.com", "direct_marketing")
    assert not reg.is_restricted("email", "eve@example.com", "analytics")
    assert req.results["PyReverseETL"].detail == "restriction_registry"
    assert report.status == "completed"


def test_cli_restrictions(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("PYDSR_ERASURE_KEY", KEY.decode())
    db = str(tmp_path / "e.db")
    ErasureRegistry(db).restrict({"email": "ada@example.com"}, "dsr_1", ["all"], T0)
    common = ["--store", str(tmp_path / "s.db"), "--evidence", str(tmp_path / "ev.jsonl")]
    assert main([*common, "restricted", "--erasure", db, "--kind", "email", "--value", "Ada@example.com"]) == 0
    assert main([*common, "restrictions", "--erasure", db]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 1
    assert main([*common, "lift", "--erasure", db, "--kind", "email", "--value", "ada@example.com"]) == 0
    assert "Art. 18(3)" in capsys.readouterr().err
    assert main([*common, "restricted", "--erasure", db, "--kind", "email", "--value", "ada@example.com"]) == 1
