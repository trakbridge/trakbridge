# ABOUTME: Regression tests for cleanup_spec 2.6: client IP for sessions and
# ABOUTME: login rate limiting must come from request.remote_addr, not raw XFF.
"""cleanup_spec.md 2.6 — spoofable client IP.

Four login paths in routes/auth.py stored the raw ``X-Forwarded-For``
header as the session IP, and ``AuthenticationManager._get_client_ip``
(which keys login rate limiting and lockout) took the *leftmost*
``X-Forwarded-For`` entry when ``PROXY_TRUSTED`` was on. The leftmost
entry is whatever the client sent; a proxy appends the real address.

When a proxy is trusted, werkzeug's ProxyFix (configured in app.py)
already sets ``request.remote_addr`` to the client address the trusted
proxy saw. Without a proxy, ``remote_addr`` is the socket peer. Either
way it is the only value to trust.

These tests drive the real login form; the proxied cases wrap the app
in the real ProxyFix middleware exactly as app.py does.
"""

import logging

import pytest
from flask import g
from werkzeug.middleware.proxy_fix import ProxyFix

from models.user import AccountStatus, AuthProvider, User, UserRole, UserSession
from tests.conftest import get_csrf_token

PASSWORD = "Correct-Horse-Battery-9!"
PROXY_ADDR = "10.0.0.5"
REAL_CLIENT = "203.0.113.9"


@pytest.fixture(autouse=True)
def _clean_rate_limit_state(app):
    app.auth_manager._login_attempts.clear()
    yield
    app.auth_manager._login_attempts.clear()


@pytest.fixture
def user(db_session):
    user = User(
        username="client_ip_user",
        email="client_ip_user@example.com",
        auth_provider=AuthProvider.LOCAL,
        role=UserRole.VIEWER,
        status=AccountStatus.ACTIVE,
    )
    user.set_password(PASSWORD)
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def behind_trusted_proxy(app):
    """Wrap the app in ProxyFix(x_for=1) and enable PROXY_TRUSTED, as
    app.py does when PROXY_TRUSTED=true and TRUSTED_PROXY_COUNT=1."""
    original_wsgi = app.wsgi_app
    original_flag = app.config.get("PROXY_TRUSTED", False)
    app.wsgi_app = ProxyFix(original_wsgi, x_for=1)
    app.config["PROXY_TRUSTED"] = True
    yield
    app.wsgi_app = original_wsgi
    app.config["PROXY_TRUSTED"] = original_flag


def _post_login(app, client, password, forwarded_for=None, remote_addr=None):
    """Submit the real login form. g is reset first because the
    db_session fixture keeps one app context (and so one g) open."""
    g.pop("current_user", None)
    environ = {}
    if remote_addr:
        environ["REMOTE_ADDR"] = remote_addr
    headers = {"X-Forwarded-For": forwarded_for} if forwarded_for else {}
    return client.post(
        "/auth/login",
        data={
            "auth_method": "local",
            "username": "client_ip_user",
            "password": password,
            "csrf_token": get_csrf_token(client, app),
        },
        headers=headers,
        environ_base=environ,
    )


def _session_ip(db_session, user):
    db_session.expire_all()
    row = (
        db_session.query(UserSession)
        .filter_by(user_id=user.id)
        .order_by(UserSession.id.desc())
        .first()
    )
    assert row is not None, "login did not create a session"
    return row.ip_address


class TestSessionIp:
    def test_direct_connection_ignores_forwarded_header(
        self, app, db_session, user
    ):
        client = app.test_client()
        resp = _post_login(
            app, client, PASSWORD, forwarded_for="6.6.6.6",
            remote_addr=REAL_CLIENT,
        )
        assert resp.status_code == 302
        assert _session_ip(db_session, user) == REAL_CLIENT

    def test_trusted_proxy_records_proxy_reported_client(
        self, app, db_session, user, behind_trusted_proxy
    ):
        client = app.test_client()
        # Client sent "X-Forwarded-For: 6.6.6.6"; the proxy appended the
        # address it actually saw.
        resp = _post_login(
            app, client, PASSWORD,
            forwarded_for=f"6.6.6.6, {REAL_CLIENT}",
            remote_addr=PROXY_ADDR,
        )
        assert resp.status_code == 302
        assert _session_ip(db_session, user) == REAL_CLIENT

    def test_oversized_forwarded_header_does_not_reach_session(
        self, app, db_session, user
    ):
        """UserSession.ip_address is String(45); the raw header chain
        must never be stored there."""
        client = app.test_client()
        long_chain = ", ".join(f"198.51.100.{i}" for i in range(1, 40))
        resp = _post_login(
            app, client, PASSWORD, forwarded_for=long_chain,
            remote_addr=REAL_CLIENT,
        )
        assert resp.status_code == 302
        ip = _session_ip(db_session, user)
        assert ip == REAL_CLIENT
        assert len(ip) <= 45


class TestRateLimitIp:
    def test_rotating_spoofed_header_cannot_dodge_ip_limit(
        self, app, db_session, user, behind_trusted_proxy, caplog
    ):
        client = app.test_client()
        with caplog.at_level(logging.WARNING):
            for i in range(3):
                _post_login(
                    app, client, "wrong-password",
                    forwarded_for=f"6.6.6.{i}, {REAL_CLIENT}",
                    remote_addr=PROXY_ADDR,
                )

        # The failed-login audit events carry the real client IP too
        audit = [
            r.getMessage() for r in caplog.records
            if "Authentication event" in r.getMessage()
        ]
        assert len(audit) == 3
        assert all(f"'ip_address': '{REAL_CLIENT}'" in m for m in audit)
        assert not any("6.6.6." in m for m in audit)

        ip_keys = {
            k for k in app.auth_manager._login_attempts if k.startswith("ip:")
        }
        assert ip_keys == {f"ip:{REAL_CLIENT}"}
        attempts, _ = app.auth_manager._login_attempts[f"ip:{REAL_CLIENT}"]
        assert attempts == 3
