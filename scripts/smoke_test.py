#!/usr/bin/env python3
"""Check a running Docker deployment from end to end.

    ./vigil.sh up && ./vigil.sh demo && python3 scripts/smoke_test.py

It logs in to the console API and waits for the demo attacks to be detected.
It then kills the server without warning and checks that nothing was lost.
Needs only the standard library.
"""
from __future__ import annotations

import json
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

URL = "https://localhost:8443"
EXPECTED = {"SSH Brute Force", "SSH Password Spraying", "Successful SSH Login After Brute Force",
            "Brute-Forced Account Escalated to Root", "Exposed Secret File Served Successfully",
            "Port Scan Against Host", "Anomalous Login (UEBA)"}


class Console:
    def __init__(self) -> None:
        # The certificate is self-signed and this only talks to localhost.
        context = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor())

    def call(self, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(URL + path, data=data, headers={"Content-Type": "application/json", "X-Vigil-Request": "1"})
        with self.opener.open(request, timeout=15) as response:
            return json.loads(response.read())


def wait_for(what: str, check, timeout: float = 90):
    end = time.time() + timeout
    while time.time() < end:
        try:
            result = check()
            if result:
                print(f"ok: {what}")
                return result
        except OSError:
            pass
        time.sleep(1)
    sys.exit(f"failed: {what}")


def main() -> None:
    env = dict(line.split("=", 1) for line in Path(".env").read_text().splitlines() if "=" in line and not line.startswith("#"))
    console = Console()
    login = {"username": env["VIGIL_ADMIN_USER"], "password": env["VIGIL_ADMIN_PASSWORD"]}
    wait_for("log in to the console", lambda: console.call("/api/auth/login", login))

    def titles() -> set[str]:
        return {a["rule_title"] for a in console.call("/api/alerts?limit=500&range=30d")["items"]}
    wait_for("every demo attack is detected", lambda: titles() >= EXPECTED)
    wait_for("a critical incident joins the attack chain", lambda: any(
        i["severity"] == "critical" and i["alert_count"] >= 5 for i in console.call("/api/incidents?range=30d")["items"]))
    wait_for("the bundled agent is healthy", lambda: any(a["health"] == "healthy" for a in console.call("/api/agents")))

    alerts = console.call("/api/alerts?range=30d")["total"]
    stored = console.call("/api/system")["events_stored"]
    print(f"    {stored} events, {alerts} alerts, {console.call('/api/incidents?range=30d')['total']} incidents")
    subprocess.run(["docker", "kill", "--signal=KILL", "vigil-server"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["docker", "start", "vigil-server"], check=True, stdout=subprocess.DEVNULL)
    wait_for("the server is back after being killed", lambda: console.call("/api/system")["events_stored"] >= stored)
    if console.call("/api/alerts?range=30d")["total"] < alerts:
        sys.exit("failed: alerts were lost")
    print("ok: no events or alerts were lost")

    hidden = subprocess.run(["docker", "exec", "vigil-agent", "sh", "-c", "ls /cert; find / -xdev -name 'vigil.key' -o -xdev -name 'vigil.db' 2>/dev/null"],
                            check=True, capture_output=True, text=True).stdout.split()
    if hidden != ["vigil.crt"]:
        sys.exit(f"failed: the agent container can see {hidden}")
    print("ok: the agent container sees only the public certificate")


if __name__ == "__main__":
    main()
