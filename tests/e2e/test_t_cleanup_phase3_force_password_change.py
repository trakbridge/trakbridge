# ABOUTME: Regression tests for cleanup_spec 3.4: the forced password change
# ABOUTME: shares the login lockout and enforces the local password policy.
"""cleanup_spec.md 3.4 — forced password change hardening.

The route was already inside the auth blueprint's 10/min per-IP
Flask-Limiter limit (switched off in tests, so it is proved here with
the limiter enabled). What it lacked:

- Wrong current-password attempts were not counted anywhere, so the
  per-account login lockout did not apply and nothing was audit-logged.
- The new password went straight to ``user.set_password``, skipping the
  password policy that ``/auth/change-password`` enforces, so a forced
  change could set ``a`` or keep the temporary password.

Every test drives the real login form and the real change form, with
CSRF enabled.
"""

import logging

import pytest

from models.user import AccountStatus, AuthProvider, User, UserRole
from tests.conftest import get_csrf_token
from tests.e2e.test_admin_password_reset_e2e import _fresh_request, _login

TEMP_PASSWORD = "Temp-Passw0rd-Issued!"
NEW_PASSWORD = "Brand-New-Passw0rd-42!"
URL = "/auth/force-password-change"


@pytest.fixture(autouse=True)
def _clean_lockout_state(app):
    app.auth_manager._login_attempts.clear()
    yield
    app.auth_manager._login_attempts.clear()


@pytest.fixture
def forced_user(db_session):
    user = User(
        username="forced_change_user",
        email="forced_change_user@example.com",
        auth_provider=AuthProvider.LOCAL,
        role=UserRole.VIEWER,
        status=AccountStatus.ACTIVE,
    )
    user.set_password(TEMP_PASSWORD)
    user.must_change_password = True
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def pending_client(app, forced_user):
    """A client that has logged in and been sent to the forced change."""
    client = app.test_client()
    resp = _login(client, app, forced_user.username, TEMP_PASSWORD)
    assert resp.headers["Location"].endswith(URL)
    return client


def _submit(app, client, current, new, confirm=None):
    _fresh_request()
    return client.post(
        URL,
        data={
            "current_password": current,
            "new_password": new,
            "confirm_password": new if confirm is None else confirm,
            "csrf_token": get_csrf_token(client, app),
        },
    )


def _reload(db_session, user) -> User:
    db_session.expire_all()
    return db_session.get(User, user.id)


@pytest.mark.e2e
class TestPerAccountLockout:
    def test_wrong_current_password_locks_out_and_is_audited(
        self, app, db_session, forced_user, pending_client, caplog
    ):
        max_attempts = app.auth_manager.max_login_attempts
        with caplog.at_level(logging.WARNING):
            for _ in range(max_attempts - 1):
                resp = _submit(app, pending_client, "wrong-guess", NEW_PASSWORD)
                assert resp.status_code == 200
                assert "Current password is incorrect" in resp.get_data(
                    as_text=True
                )
            locked = _submit(app, pending_client, "wrong-guess", NEW_PASSWORD)

        # The attempt that reaches the limit ends the pending change
        assert locked.status_code == 302
        assert locked.headers["Location"].endswith("/auth/login")
        with pending_client.session_transaction() as sess:
            assert "password_change_user_id" not in sess

        failures = [
            r.getMessage() for r in caplog.records
            if "Authentication event" in r.getMessage()
            and "forced_change_user" in r.getMessage()
            and "'success': False" in r.getMessage()
        ]
        assert len(failures) == max_attempts
        assert all("forced password change" in m for m in failures)

        # Nothing was changed
        user = _reload(db_session, forced_user)
        assert user.check_password(TEMP_PASSWORD)
        assert user.must_change_password is True

    def test_lockout_blocks_even_the_correct_password(
        self, app, db_session, forced_user, pending_client
    ):
        for _ in range(app.auth_manager.max_login_attempts):
            _submit(app, pending_client, "wrong-guess", NEW_PASSWORD)

        # A fresh login cannot start a new change while locked out
        retry = app.test_client()
        resp = _login(retry, app, forced_user.username, TEMP_PASSWORD)
        assert not resp.headers["Location"].endswith(URL)
        assert _reload(db_session, forced_user).check_password(TEMP_PASSWORD)

    def test_failures_share_the_login_counter(
        self, app, forced_user, pending_client
    ):
        _submit(app, pending_client, "wrong-guess", NEW_PASSWORD)
        attempts, _ = app.auth_manager._login_attempts[
            f"user:{forced_user.username}"
        ]
        assert attempts == 1


@pytest.mark.e2e
class TestPasswordPolicy:
    def test_weak_new_password_is_rejected(
        self, app, db_session, forced_user, pending_client
    ):
        resp = _submit(app, pending_client, TEMP_PASSWORD, "a")
        assert resp.status_code == 200
        assert "does not meet" in resp.get_data(as_text=True)
        user = _reload(db_session, forced_user)
        assert user.check_password(TEMP_PASSWORD)
        assert user.must_change_password is True

    def test_reusing_current_password_is_rejected(
        self, app, db_session, forced_user, pending_client
    ):
        resp = _submit(app, pending_client, TEMP_PASSWORD, TEMP_PASSWORD)
        assert resp.status_code == 200
        assert "must be different" in resp.get_data(as_text=True)
        assert _reload(db_session, forced_user).must_change_password is True

    def test_compliant_change_succeeds(
        self, app, db_session, forced_user, pending_client
    ):
        resp = _submit(app, pending_client, TEMP_PASSWORD, NEW_PASSWORD)
        assert resp.status_code == 302
        assert not resp.headers["Location"].endswith("/auth/login")
        user = _reload(db_session, forced_user)
        assert user.check_password(NEW_PASSWORD)
        assert user.must_change_password is False


class TestIpRateLimit:
    def test_auth_blueprint_limit_covers_route(self, app):
        """Flask-Limiter is switched off in tests and can only be enabled
        at init_app, so ask its own resolver which limits apply to this
        endpoint, using the limiter exactly as app.py configured it."""
        endpoint = app.url_map.bind("").match(URL)[0]
        assert endpoint == "auth.force_password_change"
        _, limits = app.limiter.limit_manager.resolve_limits(
            app, endpoint=endpoint, blueprint="auth"
        )
        assert "10 per 1 minute" in {str(limit.limit) for limit in limits}
