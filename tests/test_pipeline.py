"""Reliability of the ingest path: crashes, odd input and hostile senders."""
import gzip
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import tracemalloc
import urllib.error
import urllib.request
import zlib

import pytest
from fastapi.testclient import TestClient

from conftest import ADMIN_PW, ENROLL, ROOT, wait_for
from vigil.config import Settings
from vigil.main import create_app, gunzip_limited


def settings(path):
    return Settings(data_dir=path, rules_dirs=[ROOT / "server" / "rules"], tls=False, admin_password=ADMIN_PW,
                    enrollment_token=ENROLL, syslog_enabled=False, threatintel_enabled=False)


@pytest.fixture
def app(tmp_path):
    with TestClient(create_app(settings(tmp_path))) as c:
        c.vigil = c.app.state.vigil
        yield c


def enroll(client, hostname="web1"):
    r = client.post("/api/v1/agents/enroll", json={"enrollment_token": ENROLL, "hostname": hostname})
    return {"Authorization": f"Bearer {r.json()['token']}"}


def failed_login(i, ip="203.0.113.9", ago=60.0):
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - ago + i))
    return {"type": "file", "path": "/var/log/auth.log",
            "line": f"{stamp} web1 sshd[{i}]: Failed password for root from {ip} port {4000 + i} ssh2"}


def send(client, agent, records, **body):
    return client.post("/api/v1/ingest", headers=agent, json={"records": records, **body})


def events(vigil, where="1=1"):
    rows = vigil.db.query(f"SELECT * FROM events WHERE {where} ORDER BY id")
    return [{**r, "fields": json.loads(r["fields"])} for r in rows]


def alerts(vigil, title):
    return vigil.db.query("SELECT * FROM alerts WHERE rule_title=?", (title,))


# ------------------------------------------------------------------ odd input
@pytest.mark.parametrize("line, stored_time", [
    ('{"@timestamp": "2026-01-02T03:04:05Z", "msg": "ISO time, as ECS loggers write it"}', None),
    ('{"@timestamp": "yesterday"}', None),
    ('{"@timestamp": 1e400}', None),
    ('{"user.name": "\\ud800"}', None),
    ('{"\\ud800": 1}', None),
    ('{"message": 5, "log.services": "sshd", "host.name": true}', None),
    ("[1, 2, 3]", None),
])
def test_one_odd_line_does_not_cost_the_batch(app, line, stored_time):
    agent = enroll(app)
    odd = {"type": "file", "path": "/var/log/app.json", "sourcetype": "json", "line": line}
    assert send(app, agent, [failed_login(0), odd, failed_login(1)]).status_code == 200
    wait_for(lambda: len(events(app.vigil, "host='web1'")) == 3)
    assert app.vigil.pipeline.errors == 0


def test_json_log_times_are_understood(app):
    agent = enroll(app)
    now = int(time.time())
    stamps = [json.dumps(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 50))), str(now - 50), str((now - 50) * 1000)]
    send(app, agent, [{"type": "file", "sourcetype": "json", "line": f'{{"@timestamp": {s}}}'} for s in stamps])
    wait_for(lambda: len(events(app.vigil, "host='web1'")) == 3)
    assert [e["ts"] for e in events(app.vigil, "host='web1'")] == [now - 50] * 3


# ------------------------------------------------------------ hostile senders
def test_future_times_cannot_hide_a_brute_force(app):
    agent = enroll(app)
    records = []
    for i in range(12):
        records += [failed_login(i), failed_login(i, ago=-86400 * (i + 1))]
    send(app, agent, records)
    wait_for(lambda: alerts(app.vigil, "SSH Brute Force"))
    forged = events(app.vigil, "fields LIKE '%event.reported_time%'")
    assert len(forged) == 12 and all(e["ts"] <= time.time() for e in forged)


def test_agents_cannot_forge_events_about_other_hosts(app):
    enroll(app, "domain-controller")
    agent = enroll(app, "web1")
    forged = {"host.name": "domain-controller", "log.product": "vigil", "event.action": "vigil_login_success"}
    send(app, agent, [{"type": "event", "fields": forged},
                      {"type": "file", "sourcetype": "json", "line": json.dumps(forged)}], host="domain-controller")
    wait_for(lambda: len(events(app.vigil, "agent_id IS NOT NULL")) == 2)
    assert {e["host"] for e in events(app.vigil, "agent_id IS NOT NULL")} == {"web1"}
    assert app.vigil.db.query_one("SELECT COUNT(*) AS n FROM agents WHERE hostname='web1'")["n"] == 1


def test_an_agent_may_follow_a_rename_of_its_own_host(app):
    agent = enroll(app, "old-name")
    send(app, agent, [failed_login(0)], host="new-name")
    wait_for(lambda: events(app.vigil, "host='new-name'"))
    assert app.vigil.db.query_one("SELECT 1 FROM audit_log WHERE action='agent_renamed'")


def bomb(megabytes):
    squeeze = zlib.compressobj(9, wbits=31)
    return b"".join(squeeze.compress(b"0" * 2**20) for _ in range(megabytes)) + squeeze.flush()


def test_a_small_upload_cannot_fill_memory(app):
    agent = enroll(app)
    body = bomb(400)
    assert len(body) < 500_000
    tracemalloc.start()
    try:
        r = app.post("/api/v1/ingest", headers={**agent, "Content-Encoding": "gzip"}, content=body)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert r.status_code == 413
    assert peak < 150 * 2**20, f"used {peak / 2**20:.0f} MB"


def test_gunzip_limited():
    from fastapi import HTTPException
    assert gunzip_limited(gzip.compress(b"x" * 100), 100) == b"x" * 100
    for data, status in [(gzip.compress(b"x" * 101), 413), (b"nonsense", 400), (gzip.compress(b"x" * 50)[:-5], 400)]:
        with pytest.raises(HTTPException) as caught:
            gunzip_limited(data, 100)
        assert caught.value.status_code == status


@pytest.mark.parametrize("body", [b"", b"[]", b"5", b'{"records": 5}', b'{"records": [], "tz_offset": "x"}', b"[" * 100_000])
def test_malformed_batches_are_refused(app, body):
    assert app.post("/api/v1/ingest", headers=enroll(app), content=body).status_code == 400


# ------------------------------------------------------------------ delivery
def test_a_batch_sent_twice_is_stored_once(app):
    agent = enroll(app)
    records = [failed_login(i) for i in range(3)]
    assert send(app, agent, records).json() == send(app, agent, records).json() == {"accepted": 3}
    send(app, agent, [failed_login(9)])
    wait_for(lambda: len(events(app.vigil, "host='web1'")) >= 4)
    assert len(events(app.vigil, "host='web1'")) == 4


def test_storage_failure_is_retried(app, monkeypatch):
    pipeline, store = app.vigil.pipeline, app.vigil.pipeline._store
    failures = iter([sqlite3.OperationalError("database or disk is full")] * 2)

    def flaky(*args):
        for failure in failures:
            raise failure
        return store(*args)
    monkeypatch.setattr(pipeline, "_store", flaky)
    monkeypatch.setattr("vigil.pipeline.RETRY_S", 0.01)
    send(app, enroll(app), [failed_login(0)])
    wait_for(lambda: len(events(app.vigil, "host='web1'")) == 1)
    assert pipeline.errors == 2
    assert app.vigil.db.query("SELECT * FROM ingest_queue") == []


def test_busy_server_asks_agents_to_retry(app):
    agent = enroll(app)
    app.vigil.pipeline.max_queue = 0
    assert send(app, agent, [failed_login(0)]).status_code == 429
    app.vigil.pipeline.max_queue = 10
    assert send(app, agent, [failed_login(0)]).status_code == 200
    wait_for(lambda: len(events(app.vigil, "host='web1'")) == 1)


# ------------------------------------------------------------------ restarts
def test_brute_force_spanning_a_restart_is_detected(tmp_path):
    with TestClient(create_app(settings(tmp_path))) as c:
        agent = enroll(c)
        send(c, agent, [failed_login(i) for i in range(6)])
        vigil = c.app.state.vigil
        wait_for(lambda: len(events(vigil, "host='web1'")) == 6)
        assert not alerts(vigil, "SSH Brute Force")
    with TestClient(create_app(settings(tmp_path))) as c:
        send(c, agent, [failed_login(i) for i in range(6, 12)])
        wait_for(lambda: alerts(c.app.state.vigil, "SSH Brute Force"))


def test_restart_does_not_repeat_alerts(tmp_path):
    with TestClient(create_app(settings(tmp_path))) as c:
        agent = enroll(c)
        send(c, agent, [failed_login(i) for i in range(12)])
        wait_for(lambda: alerts(c.app.state.vigil, "SSH Brute Force"))
        before = c.app.state.vigil.db.query("SELECT id, count FROM alerts")
    with TestClient(create_app(settings(tmp_path))) as c:
        send(c, agent, [failed_login(0, ip="192.0.2.1")])
        wait_for(lambda: events(c.app.state.vigil, "src_ip='192.0.2.1'"))
        assert c.app.state.vigil.db.query("SELECT id, count FROM alerts") == before


def test_events_stored_but_not_evaluated_are_evaluated_after_a_crash(tmp_path, monkeypatch):
    with TestClient(create_app(settings(tmp_path))) as c:
        vigil = c.app.state.vigil
        monkeypatch.setattr(vigil.pipeline, "_detect", lambda *args: None)  # "crashes" right after storing
        send(c, enroll(c), [failed_login(i) for i in range(12)])
        wait_for(lambda: len(events(vigil, "host='web1'")) == 12)
    with TestClient(create_app(settings(tmp_path))) as c:
        wait_for(lambda: alerts(c.app.state.vigil, "SSH Brute Force"))


class Server:
    """A real server process, so that it can be killed."""

    def __init__(self, data_dir):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        env = {**os.environ, "PYTHONPATH": str(ROOT / "server"), "VIGIL_DATA_DIR": str(data_dir), "VIGIL_TLS": "0",
               "VIGIL_HOST": "127.0.0.1", "VIGIL_PORT": str(self.port), "VIGIL_SYSLOG": "0", "VIGIL_THREATINTEL": "0",
               "VIGIL_ENROLLMENT_TOKEN": ENROLL, "VIGIL_ADMIN_PASSWORD": ADMIN_PW}
        self.process = subprocess.Popen([sys.executable, "-m", "vigil"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_for(self.healthy, timeout=30)

    def healthy(self):
        try:
            return self.request("/api/health", None)
        except OSError:
            return None

    def request(self, path, body, **headers):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers={"Content-Type": "application/json", **headers})
        with urllib.request.urlopen(request, timeout=10) as r:
            return json.loads(r.read())

    def kill(self):
        self.process.send_signal(signal.SIGKILL)
        self.process.wait()


def test_accepted_events_survive_kill_9(tmp_path):
    """Kill the server over and over while sending. Everything it accepted must
    be stored exactly once."""
    accepted, headers = [], None
    for round_ in range(4):
        server = Server(tmp_path)
        try:
            if headers is None:
                token = server.request("/api/v1/agents/enroll", {"enrollment_token": ENROLL, "hostname": "web1"})["token"]
                headers = {"Authorization": f"Bearer {token}"}
            for n in range(40):
                ids = [f"{round_}-{n}-{i}" for i in range(50)]
                records = [{"type": "file", "path": "/var/log/syslog", "line": f"marker {i} end"} for i in ids]
                server.request("/api/v1/ingest", {"records": records}, **headers)
                accepted += ids
        finally:
            server.kill()

    server = Server(tmp_path)
    try:
        db = sqlite3.connect(tmp_path / "vigil.db")
        wait_for(lambda: db.execute("SELECT COUNT(*) FROM ingest_queue").fetchone()[0] == 0, timeout=30)
        stored = [row[0].split()[1] for row in db.execute("SELECT message FROM events WHERE message LIKE 'marker %'")]
        db.close()
    finally:
        server.kill()
    assert sorted(stored) == sorted(accepted)
