"""
ABOUTME: End-to-end test of the admin password reset flow with CSRF enabled
ABOUTME: Admin resets a user, sees the password once, user must change it
"""

import html
import re

import pytest
from flask import g

from models.user import AccountStatus, AuthProvider, User, UserRole
from tests.conftest import get_csrf_token

ORIGINAL_PASSWORD = "Correct-Horse-Battery-9!"


def _make_user(db_session, username, role):
    user = User(
        username=username,
        email=f"{username}@example.com",
        auth_provider=AuthProvider.LOCAL,
        role=role,
        status=AccountStatus.ACTIVE,
    )
    user.set_password(ORIGINAL_PASSWORD)
    db_session.add(user)
    db_session.commit()
    return user


def _fresh_request():
    """Drop the per-request user cache before each test-client request.

    The db_session fixture holds an app context open for the whole test,
    and Flask reuses an already-pushed app context for test requests, so
    ``g`` would otherwise carry ``current_user`` from one request into the
    next. In production every request gets its own ``g``.
    """
    g.pop("current_user", None)
    g.pop("api_key", None)


def _login(client, app, username, password):
    _fresh_request()
    client.get("/auth/login")
    _fresh_request()
    return client.post(
        "/auth/login",
        data={
            "auth_method": "local",
            "username": username,
            "password": password,
            "csrf_token": get_csrf_token(client, app),
        },
    )


@pytest.mark.e2e
class TestAdminPasswordResetFlow:
    def test_reset_shows_password_once_and_user_must_change_it(
        self, app, db_session
    ):
        _make_user(db_session, "admin_reset_e2e", UserRole.ADMIN)
        target = _make_user(db_session, "target_reset_e2e", UserRole.VIEWER)

        # Admin logs in through the real login form and resets the user
        admin_client = app.test_client()
        login = _login(admin_client, app, "admin_reset_e2e", ORIGINAL_PASSWORD)
        assert login.status_code == 302

        _fresh_request()
        reset = admin_client.post(
            f"/auth/admin/users/{target.id}/reset-password",
            data={"csrf_token": get_csrf_token(admin_client, app)},
        )
        assert reset.status_code == 200, reset.headers.get("Location")
        assert reset.headers["Cache-Control"] == "no-store"
        match = re.search(
            r'data-temp-password="([^"]+)"', reset.get_data(as_text=True)
        )
        assert match
        # Decode HTML entities (`&` is in the alphabet) as a browser would
        temp_password = html.unescape(match.group(1))

        # The next page the admin sees must not repeat the password
        _fresh_request()
        detail = admin_client.get(f"/auth/admin/users/{target.id}")
        assert detail.status_code == 200
        assert temp_password not in detail.get_data(as_text=True)

        # The user logs in with the temporary password and is forced to
        # change it before reaching the app
        user_client = app.test_client()
        user_login = _login(user_client, app, "target_reset_e2e", temp_password)
        assert user_login.status_code == 302
        assert user_login.headers["Location"].endswith(
            "/auth/force-password-change"
        )

        # The original password no longer works
        old_client = app.test_client()
        old_login = _login(
            old_client, app, "target_reset_e2e", ORIGINAL_PASSWORD
        )
        assert old_login.headers["Location"].endswith("/auth/login")
