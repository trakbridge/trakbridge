"""
ABOUTME: End-to-end check that only the Authorization header carries API keys
ABOUTME: A valid tb_pat_ token works as a bearer and is refused in X-API-Key
"""

import pytest
from flask import g

from database import db
from models.user import AccountStatus, AuthProvider, User, UserApiKey, UserRole


def _fresh_request():
    """Drop the per-request user cache between test-client requests.

    The db_session fixture holds an app context open for the whole test,
    and Flask reuses an already-pushed app context for test requests, so
    ``g`` would otherwise carry ``current_user`` from one request into the
    next. In production every request gets its own ``g``.
    """
    g.pop("current_user", None)
    g.pop("api_key", None)


@pytest.mark.e2e
class TestApiKeyHeaderHandling:
    def test_valid_token_only_accepted_as_bearer(self, app, db_session):
        owner = User(
            username="x_api_key_owner",
            email="x_api_key_owner@example.com",
            auth_provider=AuthProvider.LOCAL,
            role=UserRole.ADMIN,
            status=AccountStatus.ACTIVE,
        )
        owner.set_password("Correct-Horse-Battery-9!")
        db_session.add(owner)
        db_session.commit()
        _, token = UserApiKey.generate(owner, "header check", ["api:read"])
        db.session.commit()

        client = app.test_client()

        _fresh_request()
        bearer = client.get(
            "/api/status", headers={"Authorization": f"Bearer {token}"}
        )
        assert bearer.status_code == 200

        _fresh_request()
        legacy = client.get("/api/status", headers={"X-API-Key": token})
        assert legacy.status_code == 401
