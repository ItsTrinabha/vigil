"""Ingestion pipeline: parse -> enrich -> store -> detect -> alert.

Agents' batches are saved to the `ingest_queue` table before they are
acknowledged, and leave it in the same transaction that stores their events.
A crash at any point therefore neither loses nor duplicates them. Syslog has
no acknowledgements, so those messages go through memory only.

A single worker thread does the processing, so detection state needs no extra
locking. After a restart the worker first rebuilds correlation state from
recent events, then evaluates events that were stored but not yet evaluated.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import queue
import sqlite3
import threading
import time
import zlib
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from .alerts import AlertManager
from .db import Database
from .detection.engine import Detection, DetectionEngine
from .detection.ueba import UEBA
from .enrich.geoip import GeoIP
from .enrich.threatintel import ThreatIntel
from .parsers import Normalizer
from .parsers.syslog import parse_iso

log = logging.getLogger("vigil.pipeline")

# How far ahead of the server a sender's clock may be before its times are
# replaced with the time of arrival.
CLOCK_TOLERANCE_S = 300
MAX_AGE_S = 400 * 86400
# Small batches waiting in memory are processed together, up to this many.
MAX_GROUP = 200
# Upper limits for rebuilding correlation state after a restart.
REBUILD_MAX_S = 86400
REBUILD_MAX_EVENTS = 50_000
RETRY_S = 1.0

EVALUATED = "evaluated_event_id"


@dataclass
class Batch:
    records: list[dict]
    host: str | None
    agent_id: str | None
    tz_offset: int = 0
    trusted: bool = False  # only for Vigil's own events, see Normalizer.parse


@dataclass(frozen=True)
class Saved:
    """A batch waiting in the ingest_queue table."""
    id: int


class Pipeline:
    def __init__(self, db: Database, engine: DetectionEngine, alerts: AlertManager, geoip: GeoIP,
                 intel: ThreatIntel, ueba: UEBA | None, max_queue: int = 2000):
        self.db = db
        self.engine = engine
        self.alerts = alerts
        self.geoip = geoip
        self.intel = intel
        self.ueba = ueba
        self.normalizer = Normalizer()
        self.max_queue = max_queue
        # Holds at most max_queue batches from new requests. After a restart it
        # can briefly hold more, because saved batches are never turned away.
        self.q: queue.Queue[Batch | Saved | None] = queue.Queue()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.processed = 0
        self.detections = 0
        self.errors = 0
        self.dropped = 0
        self.rate: deque = deque(maxlen=120)  # (ts, events) per batch for EPS
        self.last_error: str | None = None

    # ------------------------------------------------------------ control
    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="pipeline", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.q.put(None)
        if self._thread:
            self._thread.join(timeout=10)

    def submit(self, batch: Batch) -> bool:
        """Queue a batch in memory. Returns False if the queue is full."""
        if self.q.qsize() >= self.max_queue:
            self.dropped += 1
            return False
        self.q.put(batch)
        return True

    def submit_saved(self, body: bytes, host: str, agent_id: str, tz_offset: int, records: int, ip: str) -> bool:
        """Save an agent's batch, then queue it. Returns False if the queue is full.

        `body` is the batch as uncompressed JSON. Sending the same batch again,
        as an agent does when it missed the reply, succeeds without storing it
        twice.
        """
        if self.q.qsize() >= self.max_queue:
            return False
        now = time.time()
        digest = hashlib.sha256(agent_id.encode() + b"\0" + body).digest()
        compressed = zlib.compress(body, 1)
        with self.db.tx() as c:
            new = c.execute("INSERT OR IGNORE INTO ingest_seen(digest, ts) VALUES(?, ?)", (digest, now)).rowcount
            c.execute("UPDATE agents SET last_seen=?, events_received=events_received+?, hostname=?, ip=? WHERE id=?",
                      (now, records if new else 0, host, ip, agent_id))
            if not new:
                return True
            saved = c.execute("INSERT INTO ingest_queue(received_ts, host, agent_id, tz_offset, body) VALUES(?,?,?,?,?)",
                              (now, host, agent_id, tz_offset, compressed)).lastrowid
        self.q.put(Saved(saved))
        return True

    def eps(self) -> float:
        now = time.time()
        recent = [n for ts, n in self.rate if ts >= now - 60]
        return round(sum(recent) / 60.0, 2)

    # ------------------------------------------------------------ worker
    def _run(self) -> None:
        try:
            self.recover()
        except Exception as exc:
            self._failed("recovery failed", exc)
        last_flush = time.time()
        while not self._stop.is_set():
            group = self._next_group()
            while group and not self._stop.is_set():
                try:
                    self.process(*group)
                    group = []
                except sqlite3.OperationalError as exc:
                    # The disk is full or the database is locked. Nothing was
                    # stored, so keep the group and try again.
                    self._failed("storage unavailable, retrying", exc)
                    self._stop.wait(RETRY_S)
                except Exception as exc:
                    self._failed("pipeline batch failed", exc)
                    group = []
            if time.time() - last_flush > 5:
                last_flush = time.time()
                self._housekeeping()

    def _failed(self, what: str, exc: Exception) -> None:
        self.errors += 1
        self.last_error = repr(exc)
        log.error("%s", what, exc_info=exc)

    def _next_group(self) -> list[Batch | Saved]:
        """Wait for a batch, then add small ones that are already waiting."""
        try:
            group = [self.q.get(timeout=1.0)]
        except queue.Empty:
            return []
        while len(group) < MAX_GROUP and not isinstance(group[-1], Saved):
            try:
                group.append(self.q.get_nowait())
            except queue.Empty:
                break
        return [batch for batch in group if batch is not None]

    def _housekeeping(self) -> None:
        try:
            leftovers = self.normalizer.flush() if self.normalizer.audit._pending else []
            if leftovers:
                self.process_events(leftovers)
            if self.ueba:
                self.ueba.save()
            self.engine.corr_engine.gc(time.time())
        except Exception as exc:
            self._failed("housekeeping failed", exc)

    # ----------------------------------------------------------- recovery
    def recover(self) -> None:
        """Bring memory back in line with the database after a restart."""
        newest = self.db.query_one("SELECT COALESCE(MAX(id), 0) AS id FROM events")["id"]
        evaluated = self.db.get_setting(EVALUATED)
        if evaluated is None:  # first start, or an upgrade from a version that did not record this
            evaluated = newest
            self.db.set_setting(EVALUATED, evaluated)
        self._rebuild_correlation(evaluated)

        while not self._stop.is_set():
            rows = self.db.query("SELECT id, fields FROM events WHERE id > ? ORDER BY id LIMIT 500", (evaluated,))
            if not rows:
                break
            events = [json.loads(r["fields"]) for r in rows]
            intel_hits = [self.intel.enrich(ev) for ev in events]
            self._detect(events, [r["id"] for r in rows], intel_hits)
            evaluated = rows[-1]["id"]

        waiting = self.db.query("SELECT id FROM ingest_queue ORDER BY id")
        for row in waiting:
            self.q.put(Saved(row["id"]))
        if newest or waiting:
            log.info("recovered: %d saved batches to process", len(waiting))

    def _rebuild_correlation(self, evaluated: int) -> None:
        """Replay recent events through detection without raising alerts again."""
        timespan = min(self.engine.corr_engine.longest_timespan, REBUILD_MAX_S)
        rows = self.db.query(
            "SELECT fields FROM (SELECT id, fields FROM events WHERE id <= ? AND ts >= ? ORDER BY id DESC LIMIT ?) ORDER BY id",
            (evaluated, time.time() - timespan, REBUILD_MAX_EVENTS))
        hits = dict(self.engine.stats)
        for row in rows:
            self.engine.evaluate(json.loads(row["fields"]), None)
        self.engine.stats.clear()
        self.engine.stats.update(hits)

    # --------------------------------------------------------- processing
    def process(self, *batches: Batch | Saved) -> int:
        events: list[dict] = []
        saved_ids = [b.id for b in batches if isinstance(b, Saved)]
        for item in batches:
            batch = self._load(item) if isinstance(item, Saved) else item
            for rec in batch.records:
                if isinstance(rec, dict):
                    events.extend(self.normalizer.parse(rec, batch.host, batch.agent_id, batch.tz_offset, batch.trusted))
        return self.process_events(events, saved_ids)

    def _load(self, saved: Saved) -> Batch:
        row = self.db.query_one("SELECT * FROM ingest_queue WHERE id=?", (saved.id,))
        if row is None:
            return Batch([], None, None)
        return Batch(json.loads(zlib.decompress(row["body"]))["records"], row["host"], row["agent_id"], row["tz_offset"])

    def process_events(self, events: list[dict], saved_ids: Iterable[int] = ()) -> int:
        now = time.time()
        for ev in events:
            _clean(ev, now)
            self.geoip.enrich(ev)
        intel_hits = [self.intel.enrich(ev) for ev in events]
        ids = self._store(events, now, saved_ids)
        if events:
            self._detect(events, ids, intel_hits)
            self.processed += len(events)
            self.rate.append((time.time(), len(events)))
        return len(events)

    def _detect(self, events: list[dict], ids: list[int], intel_hits: list[list[dict]]) -> None:
        dets: list[Detection] = []
        for ev, eid, hits in zip(events, ids, intel_hits, strict=True):
            dets.extend(self.engine.evaluate(ev, eid))
            if hits:
                dets.append(self._intel_detection(ev, eid, hits))
            if self.ueba:
                for a in self.ueba.observe(ev):
                    dets.append(Detection(
                        f"ueba-{a.model}", a.title if a.model != "login_anomaly" else "Anomalous Login (UEBA)",
                        "ueba", a.severity, a.event, [eid], float(ev["@timestamp"]), float(ev["@timestamp"]),
                        a.tactics, a.techniques, {"entity": a.entity},
                        {"risk": a.risk, "factors": a.factors, "model": a.model, "entity": a.entity},
                        "Behavioural anomaly: this activity deviates from the baseline Vigil learned for the entity."))
        for d in dets:
            try:
                self.alerts.handle(d)
            except Exception as exc:
                self._failed(f"alert handling failed for {d.rule_id}", exc)
        self.db.set_setting(EVALUATED, ids[-1])
        self.detections += len(dets)

    def _intel_detection(self, ev: dict, eid: int, hits: list[dict]) -> Detection:
        ip = str(ev.get("source.ip"))
        ts = float(ev["@timestamp"])
        # Repeat sightings of the same IP on the same host merge into one alert (AlertManager dedup).
        feeds = [h["feed"] for h in hits]
        high = any(h.get("confidence") == "high" for h in hits)
        success = ev.get("event.outcome") == "success" and ev.get("event.category") in ("authentication", "webserver")
        sev = "high" if success else ("medium" if high else "low")
        cats = sorted({h.get("category") or "" for h in hits} - {""})
        title = "Successful Activity From Threat-Intel Listed IP" if success else "Activity From Threat-Intel Listed IP"
        return Detection("vigil-threatintel-ip", title, "threatintel", sev, ev, [eid], ts, ts,
                         ["initial-access"] if success else ["reconnaissance"], [],
                         {"source.ip": ip, "host.name": ev.get("host.name")},
                         {"feeds": feeds, "categories": cats, "intel_hits": hits},
                         f"{ip} appears on threat-intelligence feeds ({', '.join(feeds)}).")

    def _store(self, events: list[dict], now: float, saved_ids: Iterable[int] = ()) -> list[int]:
        ids: list[int] = []
        minute_counts: dict[int, int] = {}
        with self.db.tx() as c:
            for ev in events:
                services = ev.get("log.services") or []
                cur = c.execute(
                    "INSERT INTO events(ts, ingest_ts, host, agent_id, source, product, service, category, action, outcome, "
                    "user_name, src_ip, src_country, message, fields) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (ev["@timestamp"], now, _s(ev.get("host.name")), _s(ev.get("agent.id")),
                     _s(ev.get("log.file.path") or ev.get("log.source")), _s(ev.get("log.product")),
                     ",".join(services), _s(ev.get("log.category") or ev.get("event.category")), _s(ev.get("event.action")),
                     _s(ev.get("event.outcome")), _s(ev.get("user.name")), _s(ev.get("source.ip")),
                     _s(ev.get("source.geo.country_iso_code")), ev["message"][:16384],
                     json.dumps(ev, default=str)))
                ids.append(cur.lastrowid)
                m = int(float(ev["@timestamp"]) // 60)
                minute_counts[m] = minute_counts.get(m, 0) + 1
            c.executemany("INSERT INTO stats_minute(minute, events) VALUES(?, ?) ON CONFLICT(minute) DO UPDATE SET "
                          "events = events + excluded.events", list(minute_counts.items()))
            c.executemany("DELETE FROM ingest_queue WHERE id=?", [(i,) for i in saved_ids])
        return ids


def _s(v):
    return None if v is None else str(v)


def _clean(ev: dict, now: float) -> None:
    """Make an event safe to store, whatever the sender put in it."""
    for key, value in list(ev.items()):
        if isinstance(value, str) and not value.isascii():
            ev[key] = value.encode("utf-8", "replace").decode()  # removes lone surrogates
        if not key.isascii():
            ev[key.encode("utf-8", "replace").decode()] = ev.pop(key)
    ev["message"] = _s(ev.get("message")) or ""
    services = ev.get("log.services") or []
    ev["log.services"] = [str(x) for x in (services if isinstance(services, list) else [services])]

    reported = ev.get("@timestamp")
    ts = _timestamp(reported)
    if ts is None or ts < now - MAX_AGE_S or ts > now + CLOCK_TOLERANCE_S:
        if reported is not None:
            ev["event.reported_time"] = _s(reported) if ts is None else datetime.fromtimestamp(ts, UTC).isoformat()
        ts = now
    ev["@timestamp"] = ts


def _timestamp(value) -> float | None:
    """Epoch seconds from a number (seconds or milliseconds) or ISO 8601 text."""
    if isinstance(value, str):
        iso = parse_iso(value)
        if iso is not None:
            return iso
    try:
        ts = float(value)
    except (TypeError, ValueError):
        return None
    if ts > 1e11:
        ts /= 1000
    return ts if math.isfinite(ts) and 0 < ts < 1e10 else None
