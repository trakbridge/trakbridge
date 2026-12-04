# ABOUTME: Regression tests for cleanup_spec 3.7: CoT event times are true UTC
# ABOUTME: whatever the host timezone or the plugin timestamp's offset.
"""cleanup_spec.md 3.7 — datetime handling in cot_service_integration.

CoT times are written with ``strftime("%Y-%m-%dT%H:%M:%SZ")``, which
stamps a literal ``Z`` on whatever datetime it is given. Two paths fed
it non-UTC values:

- A plugin timestamp with an offset (``...+04:00``) had its tzinfo
  stripped with ``replace(tzinfo=None)`` instead of being converted, so
  the event was off by the offset.
- With no usable timestamp, the pytak path fell back to naive local
  ``datetime.now()``, so on any non-UTC host every such event was off
  by the host's offset.

Both event builders (pytak and the custom-XML fallback) now normalise
every event time to aware UTC; naive plugin datetimes are taken as UTC.
The module also no longer calls naive ``datetime.now()`` anywhere.
"""

import ast
import inspect
import logging
import time
from datetime import datetime, timedelta, timezone

import pytest
from lxml import etree

import services.cot_service_integration as csi
from services.cot_service_integration import QueuedCOTService

BUILDERS = [
    pytest.param(QueuedCOTService._create_pytak_events, id="pytak"),
    pytest.param(QueuedCOTService._create_custom_events, id="custom"),
]
STALE = 300
FMT = "%Y-%m-%dT%H:%M:%SZ"


@pytest.fixture
def non_utc_host(monkeypatch):
    """Run with a host timezone well away from UTC (UTC+4, no DST)."""
    monkeypatch.setenv("TZ", "Asia/Dubai")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


async def _times(builder, timestamp=None):
    location = {"name": "UTC Test", "lat": 1.0, "lon": 2.0, "uid": "UTC-1"}
    if timestamp is not None:
        location["timestamp"] = timestamp
    events = await builder([location], "a-f-G", STALE, "stream")
    assert len(events) == 1
    root = etree.fromstring(events[0])
    return root.get("time"), root.get("start"), root.get("stale")


def _parse(value: str) -> datetime:
    return datetime.strptime(value, FMT).replace(tzinfo=timezone.utc)


@pytest.mark.parametrize("builder", BUILDERS)
class TestEventTimesAreUtc:
    async def test_offset_string_is_converted(self, builder):
        t, start, stale = await _times(builder, "2026-12-03T10:00:00+04:00")
        assert t == "2026-12-03T06:00:00Z"
        assert start == t
        assert stale == "2026-12-03T06:05:00Z"

    async def test_z_string_is_unchanged(self, builder):
        t, _, _ = await _times(builder, "2026-12-03T10:00:00Z")
        assert t == "2026-12-03T10:00:00Z"

    async def test_aware_datetime_is_converted(self, builder):
        ts = datetime(2026, 12, 3, 10, 0, tzinfo=timezone(timedelta(hours=-5)))
        t, _, _ = await _times(builder, ts)
        assert t == "2026-12-03T15:00:00Z"

    async def test_naive_datetime_is_taken_as_utc(self, builder):
        t, _, _ = await _times(builder, datetime(2026, 12, 3, 10, 0))
        assert t == "2026-12-03T10:00:00Z"

    async def test_missing_timestamp_is_now_utc(self, builder, non_utc_host):
        before = datetime.now(timezone.utc).replace(microsecond=0)
        t, _, stale = await _times(builder)
        after = datetime.now(timezone.utc)
        assert before <= _parse(t) <= after
        assert _parse(stale) - _parse(t) == timedelta(seconds=STALE)

    async def test_invalid_timestamp_falls_back_to_now_utc(
        self, builder, non_utc_host, caplog
    ):
        before = datetime.now(timezone.utc).replace(microsecond=0)
        with caplog.at_level(logging.WARNING):
            t, _, _ = await _times(builder, "not-a-time")
        assert before <= _parse(t) <= datetime.now(timezone.utc)
        assert "not-a-time" in caplog.text


def test_module_has_no_naive_now_calls():
    """Every datetime.now() in the module must pass a timezone."""
    tree = ast.parse(inspect.getsource(csi))
    naive = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("now", "utcnow")
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "datetime"
        and (node.func.attr == "utcnow" or not (node.args or node.keywords))
    ]
    assert naive == [], f"naive datetime.now()/utcnow() at lines {naive}"
