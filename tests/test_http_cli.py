import http.server
import json
import threading

import pytest
from conftest import KEY

from pydsr import SIGNATURE_HEADER, ErasureRegistry, HttpConnector, sign, verify_signature
from pydsr.cli import main
from pydsr.connectors import DsrTask

SECRET = b"shared-secret"


def test_signature_round_trip():
    body = b'{"a":1}'
    header = sign(SECRET, body, timestamp=1000)
    assert verify_signature(SECRET, header, body, now=1100)
    assert not verify_signature(SECRET, header, body + b" ", now=1100)
    assert not verify_signature(SECRET, header, body, now=5000)  # stale
    assert not verify_signature(b"other", header, body, now=1100)
    assert not verify_signature(SECRET, "garbage", body)


def test_http_requires_tls_off_localhost():
    with pytest.raises(ValueError, match="https"):
        HttpConnector("http://crm.example.com/dsr", SECRET)


@pytest.fixture
def server():
    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["content-length"]))
            ok = verify_signature(SECRET, self.headers[SIGNATURE_HEADER], body)
            task = json.loads(body)
            received.append(task)
            if not ok:
                self.send_response(401)
                self.end_headers()
                return
            answer = {"outcome": "not_found"} if task["system"] == "Squid-CRM" else {"outcome": "done"}
            out = json.dumps(answer).encode()
            self.send_response(200)
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}/dsr", received
    srv.shutdown()


def test_http_connector(server):
    url, received = server
    task = DsrTask("dsr_1", "PCH", "erasure", "sub_1")
    assert HttpConnector(url, SECRET).handle(task) == {"outcome": "done"}
    assert HttpConnector(url, b"wrong").handle(task) == {"outcome": "failed", "detail": "http_401"}
    assert received[0]["schema"] == "dsr-task.v1"


def test_cli_end_to_end(server, tmp_path, monkeypatch, capsys):
    url, received = server
    monkeypatch.setenv("DSR_SECRET", SECRET.decode())
    monkeypatch.setenv("PYDSR_ERASURE_KEY", KEY.decode())
    conn = tmp_path / "connectors.json"
    conn.write_text(json.dumps({s: {"url": url, "secret_env": "DSR_SECRET"} for s in ("PyCustomerHub", "Squid-CRM")}))
    base = ["--store", str(tmp_path / "dsr.db"), "--evidence", str(tmp_path / "ev.jsonl")]

    assert main([*base, "new", "--type", "erasure", "--subject", "sub_9", "--id", "email=eve@example.com", "--system", "PyCustomerHub", "--system", "Squid-CRM", "--received-at", "2026-12-07T10:00:00Z"]) == 0
    created = json.loads(capsys.readouterr().out)
    rid = created["request_id"]
    assert created["deadline_at"] == "2027-01-07T10:00:00Z" and "identifiers" not in created

    erasure_db = str(tmp_path / "erasure.db")
    assert main([*base, "run", rid, "--connectors", str(conn), "--erasure", erasure_db]) == 2  # not verified
    capsys.readouterr()
    assert main([*base, "verify", rid]) == 0
    assert main([*base, "run", rid, "--connectors", str(conn), "--erasure", erasure_db]) == 0
    done = json.loads(capsys.readouterr().out.split("\n}\n")[-2] + "\n}")
    assert done["status"] == "completed"
    assert {t["system"] for t in received} == {"PyCustomerHub", "Squid-CRM"}
    assert ErasureRegistry(erasure_db, key=KEY).is_erased("email", "EVE@example.com")
    assert main(["erased", "--erasure", erasure_db, "--kind", "email", "--value", "eve@example.com"]) == 0
    assert main(["erased", "--erasure", erasure_db, "--kind", "email", "--value", "x@example.com"]) == 1
    capsys.readouterr()
    assert main(["tombstones", "--erasure", erasure_db]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 2  # subject_id and email
    assert main([*base, "evidence-verify"]) == 0
    assert "eve@" not in (tmp_path / "ev.jsonl").read_text()
    capsys.readouterr()
    assert main([*base, "overdue", "--now", "2027-02-01T00:00:00Z"]) == 0


def test_cli_systems_from_registry(tmp_path, capsys):
    pytest.importorskip("pyprivacycore")
    reg = tmp_path / "processing.json"
    act = {"purposes": ["p"], "data_categories": ["contact"], "legal_basis": "contract", "retention": {"policy": "x"}}
    reg.write_text(json.dumps([
        {**act, "id": "a", "repository": "PyCustomerHub", "data_subject_categories": ["customers"]},
        {**act, "id": "b", "repository": "HR", "data_subject_categories": ["employees"]},
    ]))
    base = ["--store", str(tmp_path / "dsr.db"), "--evidence", str(tmp_path / "ev.jsonl")]
    assert main([*base, "new", "--type", "access", "--subject", "s", "--registry", str(reg), "--subject-category", "customers"]) == 0
    assert json.loads(capsys.readouterr().out)["systems"] == ["PyCustomerHub"]


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost.evil.example/dsr",
        "http://127.0.0.1.evil.example/dsr",
        "http://localhost@evil.example/dsr",
        "http://127.0.0.1:80@evil.example/dsr",
        "http:///dsr",
        "ftp://localhost/dsr",
        "http://localhost:notaport/dsr",
    ],
)
def test_plain_http_look_alikes_of_localhost_are_refused(url):
    with pytest.raises(ValueError, match="https"):
        HttpConnector(url, SECRET)


@pytest.mark.parametrize(
    "url",
    ["https://crm.example.com/dsr", "http://localhost:8080/dsr", "http://127.0.0.1/dsr", "http://[::1]:9/dsr"],
)
def test_https_and_real_localhost_are_allowed(url):
    HttpConnector(url, SECRET)


@pytest.mark.skipif(not hasattr(__import__("os"), "fchmod"), reason="POSIX permissions")
def test_store_and_exports_are_owner_only(server, tmp_path, monkeypatch, capsys):
    import os
    import stat

    url, _ = server
    monkeypatch.setenv("DSR_SECRET", SECRET.decode())
    monkeypatch.setattr(HttpConnector, "handle", lambda self, task: {"outcome": "done", "data": {"email": "s1@example.com"}})
    old = os.umask(0o022)
    try:
        conn = tmp_path / "connectors.json"
        conn.write_text(json.dumps({"PyCustomerHub": {"url": url, "secret_env": "DSR_SECRET"}}))
        store = tmp_path / "dsr.db"
        export = tmp_path / "export.json"
        export.write_text("old")
        os.chmod(export, 0o644)
        base = ["--store", str(store), "--evidence", str(tmp_path / "ev.jsonl")]
        assert main([*base, "new", "--type", "access", "--subject", "s1", "--system", "PyCustomerHub"]) == 0
        rid = json.loads(capsys.readouterr().out)["request_id"]
        assert main([*base, "verify", rid]) == 0
        assert main([*base, "run", rid, "--connectors", str(conn), "--export-to", str(export)]) == 0
    finally:
        os.umask(old)
    assert stat.S_IMODE(store.stat().st_mode) == 0o600
    assert stat.S_IMODE(export.stat().st_mode) == 0o600
