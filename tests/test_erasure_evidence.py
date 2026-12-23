import json

import pytest
from conftest import KEY

from pydsr import ErasureRegistry, EvidenceLog, fingerprint


def test_tombstones_normalise_and_filter(tmp_path):
    reg = ErasureRegistry(str(tmp_path / "e.db"), key=KEY)
    assert reg.add({"email": " Ada@Example.com ", "phone": "+44 20 7946 0000"}, "dsr_1") == 2
    assert reg.add({"email": "ada@example.com"}, "dsr_2") == 0
    assert reg.is_erased("email", "ADA@example.com")
    assert reg.is_erased("phone", "+442079460000")
    assert not reg.is_erased("email", "bob@example.com")
    rows = [{"email": "ada@example.com"}, {"email": "bob@example.com"}]
    kept, dropped = reg.filter(rows, lambda r: r)
    assert (kept, dropped) == ([{"email": "bob@example.com"}], 1)
    # persists, and is reproducible from the key alone
    again = ErasureRegistry(str(tmp_path / "e.db"), key=KEY)
    assert again.contains(fingerprint(KEY, "email", "ada@example.com"))
    assert "ada" not in json.dumps(again.export()).lower()
    assert again.release("email", "ada@example.com") and not again.is_erased("email", "ada@example.com")


def test_key_required(monkeypatch):
    monkeypatch.delenv("PYDSR_ERASURE_KEY", raising=False)
    with pytest.raises(ValueError, match="key"):
        ErasureRegistry()
    with pytest.raises(ValueError, match="16 bytes"):
        ErasureRegistry(key="short")


def test_evidence_chain_detects_tampering(tmp_path):
    path = tmp_path / "ev.jsonl"
    log = EvidenceLog(path)
    log.append(request_id="dsr_1", event="received:erasure")
    log.append(request_id="dsr_1", event="system_result", system="PCH", outcome="done")
    log.append(request_id="dsr_2", event="received:access")
    assert log.verify() == (True, None)
    assert [e["seq"] for e in log.entries("dsr_1")] == [1, 2]
    lines = path.read_text().splitlines()
    tampered = json.loads(lines[1])
    tampered["outcome"] = "not_found"
    lines[1] = json.dumps(tampered)
    path.write_text("\n".join(lines) + "\n")
    assert log.verify() == (False, 2)


def test_evidence_refuses_personal_data():
    log = EvidenceLog()
    with pytest.raises(ValueError, match="short code"):
        log.append(request_id="dsr_1", event="note", detail="ada@example.com")
    with pytest.raises(ValueError, match="not allowed"):
        log.append(request_id="dsr_1", event="x", email="a")


def test_evidence_detects_entries_removed_from_the_end(tmp_path):
    path = tmp_path / "ev.jsonl"
    log = EvidenceLog(path)
    for i in range(4):
        log.append(request_id=f"dsr_{i}", event="received:erasure")
    assert log.verify() == (True, None)
    lines = path.read_text().splitlines()
    path.write_text("\n".join(lines[:2]) + "\n")
    assert log.verify() == (False, 3)
    path.write_text("")
    assert log.verify() == (False, 1)


def test_evidence_head_can_be_checked_against_an_external_copy(tmp_path):
    log = EvidenceLog(tmp_path / "ev.jsonl")
    log.append(request_id="dsr_1", event="received:access")
    anchor = log.head()
    log.append(request_id="dsr_1", event="completed")
    # A newer log still contains the anchored entry unchanged.
    assert log.verify(anchor) == (True, None)
    assert log.verify({"count": 1, "hash": "f" * 64}) == (False, 1)
    assert log.verify({"count": 5, "hash": anchor["hash"]}) == (False, 3)


def test_evidence_tolerates_a_head_one_entry_behind(tmp_path):
    path = tmp_path / "ev.jsonl"
    log = EvidenceLog(path)
    log.append(request_id="dsr_1", event="received:access")
    head = (tmp_path / "ev.jsonl.head").read_text()
    log.append(request_id="dsr_1", event="completed")
    (tmp_path / "ev.jsonl.head").write_text(head)  # crash before the head update
    assert log.verify() == (True, None)


def test_concurrent_appends_keep_one_chain(tmp_path):
    import multiprocessing as mp

    path = tmp_path / "ev.jsonl"
    ctx = mp.get_context("spawn")
    procs = [ctx.Process(target=_append_many, args=(str(path), w)) for w in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(60)
        assert p.exitcode == 0
    log = EvidenceLog(path)
    assert len(log.entries()) == 4 * 25
    assert log.verify() == (True, None)


def _append_many(path, worker):
    log = EvidenceLog(path)
    for _ in range(25):
        log.append(request_id=f"dsr_{worker}", event="received:access")
