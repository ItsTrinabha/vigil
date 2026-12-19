#!/usr/bin/env python3
"""Measure how many events per second one Vigil server can process.

    python scripts/benchmark.py

Every event goes through the whole pipeline: parsing, GeoIP, storage in
SQLite, all bundled rules, correlation, UEBA and alerting. Agents' network
traffic is not included. Events are varied so that caches do not flatter the
result, and none of them are attacks, which is what most real traffic is like.
"""
from __future__ import annotations

import logging
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))

from vigil.app import Vigil  # noqa: E402
from vigil.config import Settings  # noqa: E402
from vigil.pipeline import Batch  # noqa: E402

BATCH = 500
MIN_SECONDS = 4.0
PROGRAMS = ["ls -la /srv/app/{}", "python3 /opt/jobs/run.py --id {}", "git -C /srv/repo{} status", "cat /srv/data/{}.csv"]
WINDOWS = [r"C:\Windows\System32\svchost.exe -k netsvcs -p -s Schedule{}", r"C:\Program Files\App\worker.exe --job {}",
           r"C:\Windows\System32\conhost.exe 0x{}", r"C:\Windows\explorer.exe /factory,{}"]


def iso(now: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))


def ssh_login(i: int, now: float) -> dict:
    return {"type": "file", "path": "/var/log/auth.log", "line":
            f"{iso(now)} web{i % 20} sshd[{i}]: Accepted publickey for user{i % 50} from 198.51.100.{i % 250} port {i % 60000} ssh2: ED25519 SHA256:key{i % 50}"}


def web_request(i: int, now: float) -> dict:
    stamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(now))
    return {"type": "file", "path": "/var/log/nginx/access.log", "line":
            f'198.51.100.{i % 250} - - [{stamp}] "GET /products/{i}?page={i % 9} HTTP/1.1" 200 {i % 9000} '
            f'"https://shop.example/" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"'}


def linux_process(i: int, now: float) -> dict:
    command = PROGRAMS[i % len(PROGRAMS)].format(i)
    return {"type": "process", "data": {"pid": i, "ppid": 1, "exe": f"/usr/bin/{command.split()[0]}", "cmdline": command,
            "uid": 1000, "user": "deploy", "cwd": "/srv", "start_ts": now, "parent_exe": "/usr/bin/bash", "parent_cmdline": "-bash"}}


def windows_process(i: int, now: float) -> dict:
    command = WINDOWS[i % len(WINDOWS)].format(i)
    image = command.split(".exe")[0] + ".exe"
    values = {"Image": image, "CommandLine": command, "ParentImage": r"C:\Windows\System32\services.exe", "User": r"CORP\svc",
              "OriginalFileName": image.rsplit("\\", 1)[-1], "ProcessId": i, "IntegrityLevel": "System", "Company": "Microsoft Corporation"}
    data = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in values.items())
    return {"type": "wineventlog", "xml":
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            f'<Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><TimeCreated SystemTime="{iso(now)}"/>'
            f'<EventRecordID>{i}</EventRecordID><Channel>Microsoft-Windows-Sysmon/Operational</Channel>'
            f'<Computer>pc{i % 20}</Computer></System><EventData>{data}</EventData></Event>'}


def measure(vigil: Vigil, make) -> tuple[float, int]:
    done, spent = 0, 0.0
    while spent < MIN_SECONDS:
        now = time.time()
        records = [make(i, now) for i in range(done, done + BATCH)]
        started = time.perf_counter()
        vigil.pipeline.process(Batch(records, "bench", "agt_bench"))
        spent += time.perf_counter() - started
        done += BATCH
    return done / spent, done


def main() -> None:
    logging.disable(logging.WARNING)
    with tempfile.TemporaryDirectory() as tmp:
        vigil = Vigil(Settings(data_dir=Path(tmp), rules_dirs=[ROOT / "server" / "rules"], admin_password="x" * 12,
                               enrollment_token="x", syslog_enabled=False, threatintel_enabled=False))
        print(f"{vigil.engine.report.rules} rules, {vigil.engine.report.correlations} correlations\n")
        print(f"{'events':<18}{'per second':>12}{'measured over':>16}")
        for make in (ssh_login, web_request, linux_process, windows_process):
            rate, count = measure(vigil, make)
            category = vigil.db.query_one("SELECT category FROM events ORDER BY id DESC LIMIT 1")["category"]
            print(f"{make.__name__.replace('_', ' '):<18}{rate:>12,.0f}{count:>16,}   ({category})")


if __name__ == "__main__":
    main()
