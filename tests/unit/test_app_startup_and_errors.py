# ABOUTME: Tests for app.py startup reporting and error classification: one
# ABOUTME: stream summary, real DB errors only, and Talisman failures unmasked.
"""app.py fixes shipped with 2.3.0.

- ``start_active_streams`` logged its "Stream Startup Results" summary
  inside the per-stream loop, so it printed a partial summary after
  every stream.
- The catch-all exception handler treated any exception whose type name
  contained "data" or "internal", or whose message contained
  "connection", as a database error. ``EncryptionDataError`` and TAK
  connection failures were reported to users as database problems.
- Talisman setup ran inside the database-extension ``try``, so a
  security-header misconfiguration was logged and raised as a database
  initialisation failure.
"""

import logging
import sqlite3

import pytest
from flask import g
from sqlalchemy.exc import OperationalError

import app as app_module
from services.exceptions import EncryptionDataError


# ===========================================================================
# Stream startup summary
# ===========================================================================


class _ReadyStreamManager:
    """Stands in for the stream manager's readiness flags and start call;
    the summary logging under test is the real start_active_streams."""

    class _Loop:
        def is_running(self):
            return True

    def __init__(self):
        self._loop = self.loop = self._Loop()
        self.session_manager = type("S", (), {"session": object()})()
        self.started = []

    def start_stream_sync(self, stream_id):
        self.started.append(stream_id)
        return True


def test_startup_summary_logged_once(app, db_session, monkeypatch, caplog):
    from models.stream import Stream

    for i in range(3):
        db_session.add(
            Stream(name=f"Startup {i}", plugin_type="garmin", is_active=True)
        )
    db_session.commit()

    manager = _ReadyStreamManager()
    monkeypatch.setattr(app, "stream_manager", manager, raising=False)
    monkeypatch.setattr(app_module.time, "sleep", lambda s: None)

    with caplog.at_level(logging.INFO, logger="main"):
        app_module.start_active_streams()

    summaries = [
        r for r in caplog.records if "Stream Startup Results" in r.getMessage()
    ]
    assert len(summaries) == 1
    assert len(manager.started) == 3
    assert any(
        r.getMessage().strip() == "Started: 3" for r in caplog.records
    )


# ===========================================================================
# Exception classification
# ===========================================================================


def _handle(app, exc):
    handler = app.error_handler_spec[None][None][Exception]
    g.pop("current_user", None)
    with app.test_request_context("/", headers={"Accept": "text/html"}):
        return handler(exc)


def _is_database_response(resp):
    body, status = resp
    return status == 500 and hasattr(body, "get_json") and (
        body.get_json() is not None
    )


@pytest.mark.parametrize(
    "exc",
    [
        EncryptionDataError("Invalid input for encryption"),
        ConnectionRefusedError("connection refused by TAK server"),
        RuntimeError("Internal plugin state invalid"),
    ],
    ids=["encryption-data", "tak-connection", "internal-message"],
)
def test_non_database_errors_not_reported_as_database(app, exc, caplog):
    with caplog.at_level(logging.ERROR):
        resp = _handle(app, exc)
    assert not _is_database_response(resp)
    assert resp[1] == 500


@pytest.mark.parametrize(
    "exc",
    [
        OperationalError("SELECT 1", {}, Exception("database is locked")),
        sqlite3.OperationalError("database is locked"),
    ],
    ids=["sqlalchemy", "raw-sqlite3"],
)
def test_database_errors_still_reported_as_database(app, exc, caplog):
    with caplog.at_level(logging.ERROR):
        resp = _handle(app, exc)
    assert _is_database_response(resp)


# ===========================================================================
# Talisman setup failures
# ===========================================================================


def test_talisman_failure_is_not_reported_as_database_error(
    monkeypatch, caplog
):
    def broken_options(*args, **kwargs):
        raise RuntimeError("bad security header config")

    monkeypatch.setattr(app_module, "talisman_options", broken_options)
    with caplog.at_level(logging.ERROR):
        with pytest.raises(RuntimeError, match="bad security header config"):
            app_module.create_app("testing")
    assert "Database extension initialization" not in caplog.text
