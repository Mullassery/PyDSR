import http.server
import json
import threading

import pytest
from conftest import KEY

from pydsr import (
    SIGNATURE_HEADER,
    ErasureRegistry,
    HttpConnector,
    RegistryOnlyConnector,
    sign,
    verify_signature,
)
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
    # The address that confirms an erasure list, too, also as one of several.
    with pytest.raises(ValueError, match="https"):
        RegistryOnlyConnector(url)
    with pytest.raises(ValueError, match="https"):
        RegistryOnlyConnector(["https://tags.example.com/check", url])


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


@pytest.fixture
def tag_server():
    """Answers like PyTagShield's ``POST /api/v1/erasure/check``."""
    state = {"list": set(), "kinds": ["subject_id", "email"], "asked": [], "raw": None}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            if self.headers["Authorization"] != "Bearer tag-token":
                self.send_response(401)
                self.end_headers()
                return
            state["asked"].append(body)
            missing = len(set(body["fingerprints"]) - state["list"])
            answer = {"loaded": missing == 0, "missing": missing, "identifiers": state["kinds"]}
            out = state["raw"] or json.dumps(answer).encode()
            self.send_response(200)
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{srv.server_port}/api/v1/erasure/check"
    yield state
    srv.shutdown()


def test_cli_waits_until_the_exported_list_is_loaded(tag_server, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PYDSR_ERASURE_KEY", KEY.decode())
    monkeypatch.setenv("TAG_TOKEN", "tag-token")
    conn = tmp_path / "connectors.json"
    conn.write_text(json.dumps({"PyTagShield": {"erasure_registry": True, "confirm_url": tag_server["url"], "token_env": "TAG_TOKEN"}}))
    db = str(tmp_path / "erasure.db")
    base = ["--store", str(tmp_path / "dsr.db"), "--evidence", str(tmp_path / "ev.jsonl")]

    def cli(*args):
        assert main([*base, *args]) == 0
        return json.loads(capsys.readouterr().out)

    rid = cli("new", "--type", "erasure", "--subject", "sub_9", "--id", "email=eve@example.com", "--system", "PyTagShield")["request_id"]
    cli("verify", rid)
    run = ("run", rid, "--connectors", str(conn), "--erasure", db)

    first = cli(*run)
    assert first["status"] == "in_progress"
    assert first["results"]["PyTagShield"]["outcome"] == "pending"
    assert first["results"]["PyTagShield"]["detail"] == "erasure_list_not_loaded"
    assert "eve@" not in str(tag_server["asked"]) and "sub_9" not in str(tag_server["asked"])

    tag_server["list"] = {t["fingerprint"] for t in cli("tombstones", "--erasure", db)}
    second = cli(*run)
    assert second["status"] == "completed"
    assert second["results"]["PyTagShield"]["detail"] == "erasure_list_loaded"


def test_cli_warns_when_pytagshield_cannot_be_asked(tmp_path, capsys):
    from pydsr.cli import _connectors

    conn = tmp_path / "connectors.json"
    conn.write_text(json.dumps({"PyTagShield": {"erasure_registry": True}, "PyReverseETL": {"erasure_registry": True}}))
    _connectors(str(conn))
    err = capsys.readouterr().err
    assert err.count("warning") == 1 and "confirm_url" in err
    conn.write_text(json.dumps({"PyTagShield": {"erasure_registry": True, "confirm_url": "https://t.example", "token_env": "UNSET_TOKEN"}}))
    with pytest.raises(SystemExit, match="UNSET_TOKEN"):
        _connectors(str(conn))


def test_registry_reader_must_confirm_on_every_instance(tag_server):
    prints = {"subject_id": "aa", "email": "bb"}
    url = tag_server["url"]
    with pytest.raises(ValueError, match="https"):
        RegistryOnlyConnector("http://tags.example.com/check")
    assert RegistryOnlyConnector().confirm(prints) == {"outcome": "done", "detail": "erasure_registry"}

    tag_server["list"] = {"aa", "bb"}
    assert RegistryOnlyConnector(url, "tag-token").confirm(prints)["outcome"] == "done"
    assert RegistryOnlyConnector(url, "wrong").confirm(prints) == {"outcome": "failed", "detail": "http_401"}
    down = "http://127.0.0.1:1/check"
    assert RegistryOnlyConnector([url, down], "tag-token").confirm(prints) == {"outcome": "failed", "detail": "unreachable:URLError"}
    # It checks only an identifier this request does not have.
    tag_server["kinds"] = ["customer_id"]
    assert RegistryOnlyConnector(url, "tag-token").confirm(prints)["detail"] == "no_checked_identifier"
    for raw in (b"ok", b"[]", b'{"loaded": true}', b'{"loaded": "yes", "identifiers": ["email"]}'):
        tag_server["raw"] = raw
        assert RegistryOnlyConnector(url, "tag-token").confirm(prints) == {"outcome": "failed", "detail": "bad_response"}
