# ABOUTME: Tests that a stream which can't build its plugin says why: on
# ABOUTME: Start/Restart, in Stream.last_error, in the list, and at startup.
"""Stream start diagnostics (2.3.1).

After the 2.2.1 upgrade, streams failed to start with "Failed to create
plugin instance" and the reason existed only in the container log. Two
2.2.1 changes caused it: unsigned sideloaded plugins are no longer
loaded, and inbound plugin configs that 2.2.0 accepted now fail
validation. ``PluginManager.get_plugin()`` logs the reason and returns
``None``, so nothing upstream could show it.

These tests cover:
1. ``PluginManager.describe_plugin_failure()`` names the reason: a
   validation message, a plugin skipped for its signature, or a plugin
   that isn't installed.
2. Start and Restart refuse to start such a stream, return the reason
   and record it in ``Stream.last_error``.
3. The startup audit flags every stream that can't start, active or not.
4. The stream list shows the recorded error.
"""

import json
import logging
import textwrap

import pytest
from flask import g

from models.stream import Stream
from plugins.plugin_manager import PluginManager
from services.stream_operations_service import StreamOperationsService
from services.stream_preflight import audit_stream_plugins, plugin_failure_reason
from tests.conftest import get_csrf_token

# A generic JSON inbound config that 2.2.0 accepted and 2.2.1 rejects:
# no authentication and no source IP allowlist.
_INBOUND_NO_AUTH = {
    "lat_field": "lat",
    "lon_field": "lon",
    "uid_field": "id",
    "callsign_field": "name",
    "auth_mode": "none",
}
_INBOUND_VALID = {**_INBOUND_NO_AUTH, "ip_allowlist": "10.0.0.0/8"}

ALLOWLIST_MESSAGE = "requires a non-empty Source IP Allowlist"


def _make_stream(db_session, name, plugin_type, config, is_active=False):
    stream = Stream(
        name=name,
        plugin_type=plugin_type,
        plugin_config=json.dumps(config),
        stream_mode="inbound",
        is_active=is_active,
    )
    db_session.add(stream)
    db_session.commit()
    return stream


# ===========================================================================
# PluginManager.describe_plugin_failure
# ===========================================================================


class TestDescribePluginFailure:
    def test_creatable_plugin_has_no_failure(self, app):
        pm = app.plugin_manager
        assert pm.describe_plugin_failure(
            "generic_json_inbound", _INBOUND_VALID
        ) is None

    def test_validation_error_is_returned(self, app):
        reason = app.plugin_manager.describe_plugin_failure(
            "generic_json_inbound", _INBOUND_NO_AUTH
        )
        assert ALLOWLIST_MESSAGE in reason

    def test_unknown_plugin_is_not_installed(self, app):
        reason = app.plugin_manager.describe_plugin_failure(
            "no_such_plugin", {}
        )
        assert reason.startswith("Plugin 'no_such_plugin' is not installed.")

    def test_validate_returning_false_is_reported(self, app):
        pm = PluginManager()

        class RefusingPlugin:
            def __init__(self, config):
                pass

            def validate_config(self):
                return False

        pm.plugins["refusing"] = RefusingPlugin
        assert pm.describe_plugin_failure("refusing", {}) == (
            "Plugin 'refusing' rejected its configuration."
        )

    def test_get_plugin_still_returns_none_and_logs(self, app, caplog):
        with caplog.at_level(logging.ERROR):
            assert app.plugin_manager.get_plugin(
                "generic_json_inbound", _INBOUND_NO_AUTH
            ) is None
        assert "Failed to create plugin instance for 'generic_json_inbound'" in (
            caplog.text
        )
        assert ALLOWLIST_MESSAGE in caplog.text


class TestSkippedSideloadIsExplained:
    """An unsigned plugin in external_plugins/ is skipped at load, and a
    stream using it is told why rather than 'not installed'."""

    LOOSE_PLUGIN = textwrap.dedent("""
        from plugins.base_plugin import BaseGPSPlugin

        class UnsignedTrackerPlugin(BaseGPSPlugin):
            @property
            def plugin_name(self):
                return "unsigned_tracker"

            @property
            def plugin_metadata(self):
                return {"display_name": "Unsigned", "category": "tracker",
                        "config_fields": []}

            async def fetch_locations(self, session):
                return []
        """)

    @pytest.fixture
    def manager(self, app, tmp_path, caplog):
        (tmp_path / "unsigned_tracker.py").write_text(self.LOOSE_PLUGIN)
        pm = PluginManager()
        pm._allow_community_sideload = False
        pm._allowed_modules.add("external_plugins.unsigned_tracker")
        with app.app_context(), caplog.at_level(logging.WARNING):
            pm._load_external_plugins_directory(str(tmp_path))
        assert "Skipping sideloaded plugin 'unsigned_tracker.py'" in caplog.text
        return pm

    def test_skipped_plugin_reason_names_signature_and_setting(self, manager):
        reason = manager.describe_plugin_failure("unsigned_tracker", {})
        assert reason.startswith("Plugin 'unsigned_tracker' was not loaded:")
        assert "signature status unsigned" in reason
        assert "allow_community_sideload" in reason

    def test_other_missing_plugins_list_what_was_skipped(self, manager):
        reason = manager.describe_plugin_failure("some_other_plugin", {})
        assert reason.startswith("Plugin 'some_other_plugin' is not installed.")
        assert "unsigned_tracker" in reason

    def test_plugin_registered_later_is_no_longer_reported_refused(
        self, manager
    ):
        """A refused plugin that is later installed (e.g. signed and added
        through Plugin Admin) must drop off the refused list."""
        from plugins.base_plugin import BaseGPSPlugin

        class UnsignedTrackerPlugin(BaseGPSPlugin):
            @property
            def plugin_name(self):
                return "unsigned_tracker"

            @property
            def plugin_metadata(self):
                return {"display_name": "Unsigned", "category": "tracker",
                        "config_fields": []}

            async def fetch_locations(self, session):
                return []

        manager.register_plugin(UnsignedTrackerPlugin)
        assert "unsigned_tracker" not in manager.skipped_plugins
        assert manager.describe_plugin_failure("unsigned_tracker", {}) is None

    def test_skipped_package_reason_is_recorded(self, app, tmp_path, caplog):
        pkg = tmp_path / "unsigned_pkg"
        pkg.mkdir()
        (pkg / "plugin.yaml").write_text(
            'id: "unsigned_pkg"\nname: "unsigned_pkg"\nversion: "1.0.0"\n'
            'entry_point: "unsigned_pkg.py"\nclass_name: "UnsignedPkgPlugin"\n'
        )
        (pkg / "unsigned_pkg.py").write_text("")
        pm = PluginManager()
        pm._allow_community_sideload = False
        pm._allowed_modules.add("external_plugins.unsigned_pkg")
        with app.app_context(), caplog.at_level(logging.WARNING):
            pm._load_package_plugins(str(tmp_path))

        reason = pm.describe_plugin_failure("unsigned_pkg", {})
        assert reason.startswith("Plugin 'unsigned_pkg' was not loaded:")
        assert "signature status unsigned" in reason
        assert "Tier 'community' requires a valid signature" in reason


# ===========================================================================
# Start and Restart
# ===========================================================================


class _RecordingStreamManager:
    """Records start/restart calls; the code under test is the real
    StreamOperationsService."""

    def __init__(self):
        self.started = []
        self.restarted = []

    def start_stream_sync(self, stream_id):
        self.started.append(stream_id)
        return True

    def restart_stream_sync(self, stream_id):
        self.restarted.append(stream_id)
        return True


@pytest.fixture
def ops(app, db_session):
    from database import db

    manager = _RecordingStreamManager()
    return StreamOperationsService(manager, db), manager


class TestStartRefusesUnstartableStream:
    def test_start_returns_reason_and_records_it(self, ops, db_session, caplog):
        service, manager = ops
        stream = _make_stream(
            db_session, "Broken inbound", "generic_json_inbound", _INBOUND_NO_AUTH
        )

        with caplog.at_level(logging.WARNING):
            result = service.start_stream_with_enable(stream.id)

        assert result["success"] is False
        assert result["error"].startswith("Failed to start stream: ")
        assert ALLOWLIST_MESSAGE in result["error"]
        assert manager.started == []

        db_session.expire_all()
        assert ALLOWLIST_MESSAGE in stream.last_error
        # Not enabled: a stream that can't start mustn't auto-start next boot
        assert stream.is_active is False
        assert f"Stream {stream.id} (Broken inbound) cannot start" in caplog.text

    def test_valid_stream_still_starts(self, ops, db_session):
        service, manager = ops
        stream = _make_stream(
            db_session, "Good inbound", "generic_json_inbound", _INBOUND_VALID
        )
        result = service.start_stream_with_enable(stream.id)
        assert result["success"] is True
        assert manager.started == [stream.id]

    def test_restart_returns_reason(self, ops, db_session, caplog):
        service, manager = ops
        stream = _make_stream(
            db_session, "Broken restart", "generic_json_inbound",
            _INBOUND_NO_AUTH, is_active=True,
        )
        with caplog.at_level(logging.WARNING):
            result = service.restart_stream(stream.id)
        assert result["success"] is False
        assert result["error"].startswith("Failed to restart stream: ")
        assert ALLOWLIST_MESSAGE in result["error"]
        assert manager.restarted == []
        db_session.expire_all()
        assert ALLOWLIST_MESSAGE in stream.last_error

    def test_missing_plugin_reason(self, ops, db_session, caplog):
        service, manager = ops
        stream = _make_stream(db_session, "Gone", "removed_plugin", {})
        with caplog.at_level(logging.WARNING):
            result = service.start_stream_with_enable(stream.id)
        assert result["error"].startswith(
            "Failed to start stream: Plugin 'removed_plugin' is not installed."
        )


class TestStartRoute:
    def test_start_endpoint_returns_reason(
        self, app, authenticated_client, db_session, caplog
    ):
        stream = _make_stream(
            db_session, "Route broken", "generic_json_inbound", _INBOUND_NO_AUTH
        )
        g.pop("current_user", None)
        client = authenticated_client("admin")
        token = get_csrf_token(client, app)
        with caplog.at_level(logging.WARNING):
            resp = client.post(
                f"/streams/{stream.id}/start", headers={"X-CSRFToken": token}
            )
        assert resp.status_code == 400
        assert ALLOWLIST_MESSAGE in resp.get_json()["error"]


# ===========================================================================
# Startup audit
# ===========================================================================


class TestStartupAudit:
    def test_flags_every_unstartable_stream(self, app, db_session, caplog):
        broken_active = _make_stream(
            db_session, "Audit broken active", "generic_json_inbound",
            _INBOUND_NO_AUTH, is_active=True,
        )
        broken_idle = _make_stream(
            db_session, "Audit broken idle", "removed_plugin", {}
        )
        good = _make_stream(
            db_session, "Audit good", "generic_json_inbound", _INBOUND_VALID
        )

        with caplog.at_level(logging.WARNING):
            flagged = audit_stream_plugins()

        assert flagged == 2
        db_session.expire_all()
        assert ALLOWLIST_MESSAGE in broken_active.last_error
        assert broken_idle.last_error.startswith(
            "Plugin 'removed_plugin' is not installed."
        )
        assert good.last_error is None
        assert f"Stream {broken_active.id} (Audit broken active) cannot start" in (
            caplog.text
        )
        assert "2 stream(s) cannot start" in caplog.text

    def test_good_streams_log_nothing(self, app, db_session, caplog):
        _make_stream(
            db_session, "Only good", "generic_json_inbound", _INBOUND_VALID
        )
        with caplog.at_level(logging.WARNING):
            assert audit_stream_plugins() == 0
        assert "cannot start" not in caplog.text

    def test_plugin_failure_reason_for_stream(self, app, db_session):
        stream = _make_stream(
            db_session, "Reason", "generic_json_inbound", _INBOUND_NO_AUTH
        )
        assert ALLOWLIST_MESSAGE in plugin_failure_reason(stream)

    def test_delayed_startup_runs_audit_before_streams(self, app, monkeypatch):
        import app as app_module

        order = []
        monkeypatch.setattr(app_module, "app", app)
        monkeypatch.setattr(app_module.time, "sleep", lambda s: None)
        monkeypatch.setattr(app_module, "should_run_delayed_startup", lambda: True)
        monkeypatch.setattr(
            app_module, "initialize_admin_user_if_needed", lambda: None
        )
        monkeypatch.setattr(
            app_module, "migrate_legacy_encryption_if_needed", lambda: None
        )
        monkeypatch.setattr(
            app_module, "audit_stream_plugins", lambda: order.append("audit")
        )
        monkeypatch.setattr(
            app_module, "start_active_streams", lambda: order.append("start")
        )
        app_module.delayed_startup()
        assert order == ["audit", "start"]


# ===========================================================================
# Stream list
# ===========================================================================


class TestStreamListShowsError:
    def test_list_shows_last_error(self, authenticated_client, db_session):
        stream = _make_stream(
            db_session, "Listed broken", "generic_json_inbound", _INBOUND_NO_AUTH
        )
        stream.last_error = "Plugin 'x' is not installed."
        db_session.commit()

        g.pop("current_user", None)
        resp = authenticated_client("admin").get("/streams/")
        html = resp.get_data(as_text=True)
        assert resp.status_code == 200
        assert 'stream-error' in html
        assert "Plugin &#39;x&#39; is not installed." in html
