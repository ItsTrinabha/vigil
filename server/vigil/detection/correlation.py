"""Sigma correlation rules (Sigma specification v2).

    correlation:
      type: event_count | value_count | temporal | temporal_ordered
      rules: [base rule names or ids]
      group-by: [fields]
      timespan: 10m
      condition: {gte: 5}            # value_count also takes field: <name>
      aliases: {alias: {rule: field}}   # optional per-rule field renames
    generate: false                   # whether base rules also alert

Correlations can reference other correlations, which is how multi-stage
chains such as "brute force -> successful login -> sudo to root" are built.
State is kept in memory and bounded per group. Matches are ordered by event
time, not arrival, so logs that arrive late (an agent catching up after an
outage) are still correlated with the events around them.
"""
from __future__ import annotations

import re
import threading
import time
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from .sigma import LEVELS, SigmaError, _field_values, _to_str

TYPES = ("event_count", "value_count", "temporal", "temporal_ordered")
MAX_PER_GROUP = 5000


def parse_timespan(s: Any) -> float:
    if isinstance(s, (int, float)):
        return float(s)
    m = re.fullmatch(r"\s*(\d+)\s*([smhdw]?)\s*", str(s))
    if not m:
        raise SigmaError(f"bad timespan {s!r}")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]


def _cond_ok(cond: dict, value: float) -> bool:
    value = float(value)
    checks = {"gt": value.__gt__, "gte": value.__ge__, "lt": value.__lt__, "lte": value.__le__, "eq": value.__eq__}
    ok = True
    for k, fn in checks.items():
        if k in cond:
            ok = ok and fn(float(cond[k]))
    if "range" in cond:
        lo, _, hi = str(cond["range"]).partition("..")
        ok = ok and float(lo) <= value <= float(hi)
    return ok


@dataclass
class CorrelationRule:
    id: str
    title: str
    level: str
    type: str
    rules: list[str]
    group_by: list[str]
    timespan: float
    condition: dict
    tags: list[str]
    path: str
    description: str = ""
    name: str | None = None
    generate: bool = False
    aliases: dict = field(default_factory=dict)
    error: str | None = None
    enabled: bool = True
    status: str = "experimental"
    author: str = ""
    falsepositives: list[str] = field(default_factory=list)

    @property
    def techniques(self) -> list[str]:
        return [m.group(1).upper() for t in self.tags if (m := re.match(r"^attack\.(t\d{4}(?:\.\d{3})?)$", t, re.I))]

    @property
    def tactics(self) -> list[str]:
        return [m.group(1).replace("_", "-").lower() for t in self.tags
                if (m := re.match(r"^attack\.([a-z][a-z_-]+)$", t, re.I))]

    def summary(self) -> dict:
        return {"id": self.id, "title": self.title, "level": self.level, "status": self.status,
                "description": self.description, "tags": self.tags, "techniques": self.techniques,
                "tactics": self.tactics, "logsource": {}, "path": self.path, "error": self.error,
                "enabled": self.enabled, "name": self.name, "type": "correlation",
                "correlation": {"type": self.type, "rules": self.rules, "group-by": self.group_by,
                                "timespan": self.timespan, "condition": self.condition},
                "author": self.author, "falsepositives": self.falsepositives, "references": []}


def compile_correlation(doc: dict, path: str = "") -> CorrelationRule:
    c = doc.get("correlation") or {}
    level = str(doc.get("level") or "high").lower()
    rule = CorrelationRule(
        id=str(doc.get("id") or doc.get("name") or doc.get("title")), title=str(doc.get("title") or "correlation"),
        level=level if level in LEVELS else "high", type=str(c.get("type") or ""),
        rules=[str(r) for r in (c.get("rules") or [])], group_by=[str(g) for g in (c.get("group-by") or [])],
        timespan=0, condition=dict(c.get("condition") or {}), tags=[str(t) for t in doc.get("tags") or []],
        path=path, description=str(doc.get("description") or "").strip(), name=doc.get("name"),
        generate=bool(c.get("generate", doc.get("generate", False))), aliases=dict(c.get("aliases") or {}),
        status=str(doc.get("status") or "experimental"), author=str(doc.get("author") or ""),
        falsepositives=[str(x) for x in doc.get("falsepositives") or []])
    try:
        if rule.type not in TYPES:
            raise SigmaError(f"unsupported correlation type {rule.type!r}")
        if not rule.rules:
            raise SigmaError("correlation without rules")
        rule.timespan = parse_timespan(c.get("timespan") or c.get("timeframe") or "5m")
        if rule.type in ("event_count", "value_count") and not rule.condition:
            raise SigmaError("missing condition")
        if rule.type == "value_count" and not rule.condition.get("field"):
            raise SigmaError("value_count needs condition.field")
    except SigmaError as exc:
        rule.error = str(exc)
    return rule


@dataclass
class Hit:
    """A base-rule (or correlation) match flowing into the correlation engine."""
    rule_keys: tuple[str, ...]   # names/ids the matched rule can be referenced by
    ts: float
    event: dict
    event_ids: list[int]


@dataclass(slots=True)
class _Seen:
    """One match remembered for a group."""
    ts: float
    ref: str
    value: str | None
    event_ids: list[int]
    event: dict
    arrived: float


def _ts(seen: _Seen) -> float:
    return seen.ts


@dataclass
class CorrelationMatch:
    rule: CorrelationRule
    group: dict
    first_ts: float
    last_ts: float
    event_ids: list[int]
    event: dict          # the last contributing event, merged with group fields
    details: dict


class CorrelationEngine:
    def __init__(self, rules: list[CorrelationRule]):
        self.rules = [r for r in rules if not r.error]
        self._lock = threading.Lock()
        # rule.id -> group key -> matches ordered by event time
        self._state: dict[str, dict[tuple, list[_Seen]]] = defaultdict(dict)
        self._by_ref: dict[str, list[CorrelationRule]] = defaultdict(list)
        for r in self.rules:
            for ref in r.rules:
                self._by_ref[ref].append(r)

    @property
    def longest_timespan(self) -> float:
        return max((r.timespan for r in self.rules), default=0.0)

    def referenced(self) -> set[str]:
        return set(self._by_ref)

    def _group_values(self, rule: CorrelationRule, ref: str, ev: dict) -> tuple | None:
        vals = []
        for g in rule.group_by:
            fname = g
            alias = rule.aliases.get(g)
            if isinstance(alias, dict) and ref in alias:
                fname = alias[ref]
            v = _field_values(ev, fname)
            if not v or v[0] in (None, ""):
                return None
            vals.append(_to_str(v[0]))
        return tuple(vals)

    def process(self, hit: Hit, now: float | None = None, _depth: int = 0) -> list[CorrelationMatch]:
        now = time.time() if now is None else now
        out: list[CorrelationMatch] = []
        seen: set[str] = set()
        for ref in hit.rule_keys:
            for rule in self._by_ref.get(ref, []):
                if rule.id in seen or not rule.enabled:
                    continue
                seen.add(rule.id)
                m = self._feed(rule, ref, hit, now)
                if m:
                    out.append(m)
        if _depth < 4:  # chained correlations
            for m in list(out):
                keys = tuple(k for k in (m.rule.name, m.rule.id) if k)
                out.extend(self.process(Hit(keys, m.last_ts, m.event, m.event_ids), now, _depth + 1))
        return out

    def _feed(self, rule: CorrelationRule, ref: str, hit: Hit, now: float) -> CorrelationMatch | None:
        key = self._group_values(rule, ref, hit.event)
        if key is None:
            return None
        value = None
        if rule.type == "value_count":
            fname = rule.condition["field"]
            alias = rule.aliases.get(fname)
            if isinstance(alias, dict) and ref in alias:
                fname = alias[ref]
            v = _field_values(hit.event, fname)
            if not v or v[0] in (None, ""):
                return None
            value = _to_str(v[0])
        seen = _Seen(hit.ts, ref, value, hit.event_ids, hit.event, now)
        with self._lock:
            items = self._state[rule.id].setdefault(key, [])
            position = self._remember(items, seen, rule.timespan)
            found = self._find_window(rule, items, position)
            if not found:
                return None
            start, end, details = found
            window = items[start:end]
            del items[:end]
        group = dict(zip(rule.group_by, key, strict=True))
        ev = {**window[-1].event, **group}
        ids = list(dict.fromkeys(i for item in window for i in item.event_ids))
        return CorrelationMatch(rule, group, window[0].ts, window[-1].ts, ids[-500:], ev, details)

    @staticmethod
    def _remember(items: list[_Seen], seen: _Seen, timespan: float) -> int:
        """Insert in time order and return the position.

        Old entries are dropped only once they are outside the window by both
        event time and arrival time. During a catch-up everything arrives at
        once with old event times, and dropping by event time alone would let
        one current event push the whole backlog out.
        """
        newest = max(seen.ts, items[-1].ts) if items else seen.ts
        expired = 0
        for item in items:
            if item.ts >= newest - timespan or item.arrived >= seen.arrived - timespan:
                break
            expired += 1
        if len(items) - expired >= MAX_PER_GROUP:
            expired += 1
        del items[:expired]
        position = bisect_right(items, seen.ts, key=_ts)
        items.insert(position, seen)
        return position

    def _find_window(self, rule: CorrelationRule, items: list[_Seen], position: int) -> tuple[int, int, dict] | None:
        """Find a window that includes the new entry and satisfies the rule.

        The new entry is usually the latest, which leaves one window to check.
        """
        latest = items[position].ts + rule.timespan
        for last in range(position, len(items)):
            if items[last].ts > latest:
                break
            start = bisect_left(items, items[last].ts - rule.timespan, key=_ts)
            fired, details = self._evaluate(rule, items, start, last + 1)
            if fired:
                return start, last + 1, details
        return None

    def _evaluate(self, rule: CorrelationRule, items: list[_Seen], start: int, end: int) -> tuple[bool, dict]:
        if rule.type == "event_count":
            n = end - start
            return _cond_ok(rule.condition, n), {"event_count": n}
        window = items[start:end]
        if rule.type == "value_count":
            distinct = {x.value for x in window}
            n = len(distinct)
            return _cond_ok(rule.condition, n), {"value_count": n, "field": rule.condition["field"],
                                                 "values": sorted(distinct)[:50]}
        refs_needed = rule.rules
        if rule.type == "temporal":
            present = {x.ref for x in window}
            ok = all(r in present for r in refs_needed)
            return ok, {"sequence": [x.ref for x in window][-20:]}
        # temporal_ordered: each referenced rule appears after the previous one
        idx = 0
        for item in window:
            if idx < len(refs_needed) and item.ref == refs_needed[idx]:
                idx += 1
        return idx == len(refs_needed), {"sequence": refs_needed}

    def gc(self, now: float) -> None:
        """Forget groups that have received nothing for a whole timespan."""
        with self._lock:
            for rule in self.rules:
                groups = self._state.get(rule.id, {})
                idle = [key for key, items in groups.items()
                        if not items or max(item.arrived for item in items[-50:]) < now - rule.timespan]
                for key in idle:
                    del groups[key]
