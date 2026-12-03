# ABOUTME: Regression tests for cleanup_spec Phase 4 L-1: Talisman security
# ABOUTME: headers apply in every environment, with dev-safe overrides.
"""cleanup_spec.md Phase 4 L-1 — security headers outside production.

Talisman was only applied in production, so dev and test never sent a
CSP, frame or referrer policy and CSP breakage could only surface in
production. It now runs everywhere:

- Same CSP, frame-options, referrer and feature policy in every
  environment.
- Outside production: no HTTPS redirect and no HSTS (HSTS would stick
  to localhost in the browser).
- The session cookie's Secure flag always follows the app's own
  SESSION_COOKIE_SECURE setting. Talisman's default forced it on for
  every request, silently overriding an explicit operator setting.
"""

import pytest
from flask import g

from app import talisman_options


def _get(app, path="/auth/login", headers=None):
    """GET with a fresh per-request cache. The app fixture keeps one app
    context (and so one ``g``) open, and Flask-WTF caches the CSRF token
    in ``g``; without clearing it the session is never written."""
    g.pop("current_user", None)
    g.pop("csrf_token", None)
    return app.test_client().get(path, headers=headers or {})


class TestHeadersInTesting:
    def test_security_headers_present(self, app):
        resp = _get(app)
        csp = resp.headers.get("Content-Security-Policy", "")
        assert "default-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert resp.headers.get("Referrer-Policy") == (
            "strict-origin-when-cross-origin"
        )
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"

    def test_no_https_redirect(self, app):
        resp = _get(app)
        assert resp.status_code == 200

    def test_no_hsts_even_behind_https_proxy(self, app):
        resp = _get(app, headers={"X-Forwarded-Proto": "https"})
        assert "Strict-Transport-Security" not in resp.headers

    def test_session_cookie_follows_app_setting(self, app):
        assert app.config["SESSION_COOKIE_SECURE"] is False
        resp = _get(app)
        cookies = resp.headers.getlist("Set-Cookie")
        assert cookies, "login page should set a session cookie"
        assert not any("Secure" in c for c in cookies)
        # Talisman must not have flipped the setting during the request
        assert app.config["SESSION_COOKIE_SECURE"] is False


class TestTalismanOptions:
    @pytest.mark.parametrize("env", ["development", "testing", "staging"])
    def test_non_production_overrides(self, env):
        opts = talisman_options(
            env, force_https=True, session_cookie_secure=False
        )
        assert opts["force_https"] is False
        assert opts["strict_transport_security"] is False
        assert opts["session_cookie_secure"] is False

    def test_production_keeps_https_and_hsts(self):
        opts = talisman_options(
            "production", force_https=True, session_cookie_secure=True
        )
        assert opts["force_https"] is True
        assert opts["strict_transport_security"] is True
        assert opts["strict_transport_security_preload"] is True
        assert opts["session_cookie_secure"] is True

    def test_production_respects_https_handled_by_proxy(self):
        opts = talisman_options(
            "production", force_https=False, session_cookie_secure=True
        )
        assert opts["force_https"] is False
        assert opts["strict_transport_security"] is True

    def test_production_respects_explicit_insecure_cookie(self):
        opts = talisman_options(
            "production", force_https=True, session_cookie_secure=False
        )
        assert opts["session_cookie_secure"] is False

    def test_policies_identical_across_environments(self):
        prod = talisman_options("production", True, True)
        dev = talisman_options("development", True, False)
        for key in (
            "content_security_policy", "frame_options",
            "referrer_policy", "feature_policy",
        ):
            assert prod[key] == dev[key], key
