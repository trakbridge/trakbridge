# ABOUTME: Regression tests for cleanup_spec Phase 4 EFF-6, EFF-7, ARCH-7 and
# ABOUTME: ARCH-5: single-pass CoT extraction, imports, and off-loop stat writes.
"""cleanup_spec.md Phase 4 — efficiency and architecture items.

EFF-6: ``_extract_cot_messages`` ran its regex over the buffer twice,
the second time only to find where the last match ended.

EFF-7: ``import math`` (and ``import re``) ran inside hot functions.

ARCH-7: ``_create_pytak_config`` was ``async`` with nothing to await.

ARCH-5: ``_flush_output_stats`` ran ``db.session.get`` and ``commit``
on the event loop, from the RX routing path. The database write now
runs in an executor thread; counters are taken before the write so
messages counted meanwhile are kept, and restored if the write fails.
"""

import ast
import asyncio
import inspect
import logging
import threading
from unittest.mock import patch

import pytest
from sqlalchemy import event

import services.cot_service_integration as csi
from services.cot_service import reset_cot_service
from services.cot_service_integration import QueuedCOTService


@pytest.fixture(autouse=True)
def _reset_singleton():
    reset_cot_service()
    yield
    reset_cot_service()


@pytest.fixture
def service():
    with (
        patch("services.cot_service_integration.get_queue_manager"),
        patch("services.cot_service_integration.get_queue_monitoring_service"),
    ):
        return QueuedCOTService(_bypass_singleton_check=True)


def _cot(i):
    return f'<event uid="e{i}" type="a-f-G"><point/></event>'.encode()


# ===========================================================================
# EFF-6 / EFF-7
# ===========================================================================


class _CountingPattern:
    def __init__(self, pattern):
        self.pattern = pattern
        self.scans = 0

    def finditer(self, *args, **kwargs):
        self.scans += 1
        return self.pattern.finditer(*args, **kwargs)


class TestExtractCotMessages:
    def test_buffer_is_scanned_once(self, service, monkeypatch):
        counter = _CountingPattern(csi._COT_EVENT_RE)
        monkeypatch.setattr(csi, "_COT_EVENT_RE", counter)
        buffer = _cot(1) + _cot(2) + b"<event uid='partial'"
        messages, remaining = service._extract_cot_messages(buffer)
        assert messages == [_cot(1), _cot(2)]
        assert remaining == b"<event uid='partial'"
        assert counter.scans == 1

    def test_no_complete_message_keeps_buffer(self, service):
        messages, remaining = service._extract_cot_messages(b"<event a='1'>")
        assert messages == []
        assert remaining == b"<event a='1'>"

    def test_bytes_between_messages_are_dropped(self, service):
        messages, remaining = service._extract_cot_messages(
            b"noise" + _cot(1) + b"\n" + _cot(2) + b"tail"
        )
        assert messages == [_cot(1), _cot(2)]
        assert remaining == b"tail"


def test_no_function_level_math_or_re_imports():
    tree = ast.parse(inspect.getsource(csi))
    offenders = []
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(func):
            if isinstance(node, ast.Import) and any(
                a.name in ("math", "re") for a in node.names
            ):
                offenders.append((func.name, node.lineno))
    assert offenders == []


# ===========================================================================
# ARCH-7
# ===========================================================================


def test_create_pytak_config_is_synchronous():
    assert not inspect.iscoroutinefunction(
        QueuedCOTService._create_pytak_config
    )


# ===========================================================================
# ARCH-5
# ===========================================================================


@pytest.fixture
def stats_stream(app, db_session, monkeypatch):
    """A real stream, visible to the service's own app context."""
    import app as flask_app_module
    from models.stream import Stream

    monkeypatch.setattr(flask_app_module, "app", app)
    stream = Stream(name="Stats stream", plugin_type="garmin", is_active=True)
    db_session.add(stream)
    db_session.commit()
    return stream


@pytest.fixture
def sql_threads(app):
    """Record the thread of every SQL statement touching streams."""
    from database import db

    with app.app_context():
        engine = db.engine
    threads = []

    def _before(conn, cursor, statement, params, context, executemany):
        if "streams" in statement:
            threads.append(threading.get_ident())

    event.listen(engine, "before_cursor_execute", _before)
    yield threads
    event.remove(engine, "before_cursor_execute", _before)


class TestOutputStatsFlush:
    async def test_db_write_runs_off_the_event_loop(
        self, service, stats_stream, sql_threads, db_session
    ):
        service._output_stats[stats_stream.id] = 7
        await service._flush_output_stats(stats_stream.id)

        loop_thread = threading.get_ident()
        assert sql_threads, "flush issued no SQL against streams"
        assert loop_thread not in sql_threads

        db_session.expire_all()
        assert db_session.get(
            type(stats_stream), stats_stream.id
        ).total_messages_sent == 7
        assert service._output_stats[stats_stream.id] == 0

    async def test_messages_counted_during_write_are_kept(
        self, service, stats_stream, monkeypatch
    ):
        service._output_stats[stats_stream.id] = 5
        real_write = QueuedCOTService._write_output_stats

        def slow_write(counts):
            # A routing worker counts another message mid-write
            service._output_stats[stats_stream.id] += 2
            real_write(counts)

        monkeypatch.setattr(
            QueuedCOTService, "_write_output_stats", staticmethod(slow_write)
        )
        await service._flush_output_stats(stats_stream.id)
        assert service._output_stats[stats_stream.id] == 2

    async def test_failed_write_restores_counts(
        self, service, stats_stream, monkeypatch, caplog
    ):
        service._output_stats[stats_stream.id] = 4

        def broken_write(counts):
            raise RuntimeError("database is locked")

        monkeypatch.setattr(
            QueuedCOTService, "_write_output_stats",
            staticmethod(broken_write),
        )
        with caplog.at_level(logging.ERROR):
            await service._flush_output_stats(stats_stream.id)
        assert service._output_stats[stats_stream.id] == 4
        assert "database is locked" in caplog.text

    async def test_nothing_to_flush_issues_no_sql(
        self, service, stats_stream, sql_threads
    ):
        service._output_stats[stats_stream.id] = 0
        await service._flush_output_stats()
        assert sql_threads == []
