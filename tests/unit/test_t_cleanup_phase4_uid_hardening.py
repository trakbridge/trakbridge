# ABOUTME: Regression tests for cleanup_spec Phase 4 SEC-7, SEC-8 and EFF-8:
# ABOUTME: identity UID generation/sanitising and entity-safe UID extraction.
"""cleanup_spec.md Phase 4 — UID hardening.

SEC-7: the identity UID suffix came from ``random.randint``; it now
comes from ``secrets.randbelow``.

SEC-8: the identity UID embedded the raw TAK server name
(``trakbridge-{name}-{suffix}``), so spaces, ``<``, ``&`` or ``/`` in an
operator-chosen name went straight into a CoT UID. The name is now
reduced to letters, digits and hyphens.

EFF-8: ``extract_uid_from_cot_event`` was the module's only stdlib
``xml.etree`` parse, and stdlib ElementTree expands internal entities.
It now uses defusedxml like the module's other parse sites.
"""

import ast
import inspect
import logging
import re
import uuid
from unittest.mock import patch

import pytest
from lxml import etree

import services.cot_service_integration as csi
from models.tak_server import TakServer
from services.cot_service_integration import QueuedCOTService

UID_RE = re.compile(r"^trakbridge-[A-Za-z0-9-]+-\d{6}$")


@pytest.fixture(autouse=True)
def _clear_suffix_cache():
    QueuedCOTService._identity_uid_suffixes.clear()
    yield
    QueuedCOTService._identity_uid_suffixes.clear()


def _server(db_session, name, suffix="123456"):
    server = TakServer(
        name=name, host="127.0.0.1", port=8089, protocol="tls",
        identity_enabled=True, identity_callsign="TrakBridge-Test",
        identity_uid_suffix=suffix,
    )
    db_session.add(server)
    db_session.commit()
    return server


def _uid(server) -> str:
    return etree.fromstring(
        QueuedCOTService._generate_trakbridge_identity_cot(server)
    ).get("uid")


class TestIdentityUid:
    def test_suffix_comes_from_secrets(self, app, db_session):
        with app.app_context():
            server = _server(db_session, f"srv-{uuid.uuid4().hex[:8]}", None)
            with patch.object(csi.secrets, "randbelow", return_value=42) as rb:
                uid = _uid(server)
            rb.assert_called_once_with(1_000_000)
            assert uid.endswith("-000042")
            assert server.identity_uid_suffix == "000042"

    def test_module_does_not_use_random(self):
        tree = ast.parse(inspect.getsource(csi))
        imported = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, (ast.Import, ast.ImportFrom))
            for alias in node.names
        } | {
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
        }
        assert "random" not in imported

    @pytest.mark.parametrize(
        "name, expected",
        [
            ("Ops TAK #1", "trakbridge-Ops-TAK-1-123456"),
            ("a<b>&c/d", "trakbridge-a-b-c-d-123456"),
            ("  --edge--  ", "trakbridge-edge-123456"),
        ],
    )
    def test_server_name_is_sanitised(
        self, app, db_session, name, expected
    ):
        with app.app_context():
            uid = _uid(_server(db_session, name))
        assert uid == expected
        assert UID_RE.match(uid)

    def test_clean_name_keeps_existing_uid(self, app, db_session):
        with app.app_context():
            uid = _uid(_server(db_session, "tak-prod-01"))
        assert uid == "trakbridge-tak-prod-01-123456"

    def test_name_with_nothing_usable_falls_back_to_id(
        self, app, db_session
    ):
        with app.app_context():
            server = _server(db_session, "###")
            uid = _uid(server)
        assert uid == f"trakbridge-server{server.id}-123456"


@pytest.fixture
def service():
    with (
        patch("services.cot_service_integration.get_queue_manager"),
        patch("services.cot_service_integration.get_queue_monitoring_service"),
    ):
        return QueuedCOTService(_bypass_singleton_check=True)


class TestUidExtraction:
    def test_plain_event(self, service):
        assert service.extract_uid_from_cot_event(
            b'<event uid="abc-1" type="a-f-G"/>'
        ) == "abc-1"

    def test_entity_declarations_are_refused(self, service, caplog):
        event = (
            b'<!DOCTYPE event [<!ENTITY x "expanded">]>'
            b'<event uid="&x;" type="a-f-G"/>'
        )
        with caplog.at_level(logging.ERROR):
            assert service.extract_uid_from_cot_event(event) is None
        assert "Failed to extract UID" in caplog.text

    def test_module_does_not_import_stdlib_elementtree(self):
        tree = ast.parse(inspect.getsource(csi))
        modules = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        } | {
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
        }
        assert "xml.etree.ElementTree" not in modules
        assert "xml.etree" not in modules
