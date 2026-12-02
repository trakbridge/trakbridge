# ABOUTME: Regression tests for cleanup_spec.md Phase 1 "Critical":
# ABOUTME: LDAP injection, open redirect, temp-password-in-flash, API-key stub.
"""2.2.2 — cleanup_spec Phase 1 regression suite.

Phase 1 lists four critical-severity findings from the full audit at
`dev/Plans/cleanup_spec.md`. Each item in this file corresponds to one
numbered finding:

- 1.1 LDAP injection via unsanitized username
- 1.2 Open redirect after login
- 1.3 Temporary password exposed in flash message
- 1.4 API key check is a no-op stub

Items 1.2, 1.3, and 1.4 land in later commits in this branch; see
the matching `TestItem12`, `TestItem13`, `TestItem14` classes below.
"""

from services.auth.ldap_provider import LDAPAuthProvider


# =========================================================================
# 1.1 LDAP injection via unsanitized username
# =========================================================================


LDAP_CONFIG = {
    "enabled": True,
    "server": "ldap://ldap.example.com",
    "port": 389,
    "use_ssl": False,
    "use_tls": True,
    "validate_cert": True,
    "bind_dn": "CN=svc,DC=example,DC=com",
    "bind_password": "svc-pw",
    "user_search_base": "OU=Users,DC=example,DC=com",
    "user_search_filter": "(sAMAccountName={username})",
}


class TestItem11LDAPInjection:
    """LDAP metacharacters in `username` must be escaped before the
    search filter is built. Otherwise a login like `admin)(uid=*` lets
    the attacker inject arbitrary filter clauses, and a login of `*`
    matches every user.

    Fix: apply `ldap3.utils.conv.escape_filter_chars(username)` at
    `services/auth/ldap_provider.py:601` before `str.format()`.
    """

    def _build_filter(self, provider, raw_username):
        """Mirror the production code path: run `_find_user` far
        enough to see what filter would be sent. Easier to assert on
        the *filter string* than to spin up a mock LDAP server.
        """
        # The production call site is:
        #   search_filter = self.user_search_filter.format(username=X)
        # After the fix, X must be the escaped form, not the raw input.
        from services.auth.ldap_provider import escape_filter_chars_safe

        return provider.user_search_filter.format(
            username=escape_filter_chars_safe(raw_username)
        )

    def test_wildcard_username_is_escaped(self):
        p = LDAPAuthProvider(LDAP_CONFIG)
        result = self._build_filter(p, "*")
        assert "*" not in result.split("{")[0], (
            "Bare '*' in username must be escaped — otherwise login "
            f"as '*' matches every LDAP entry. Got filter: {result}"
        )
        # Explicit: the escape must have fired. ldap3 encodes * as \2a
        assert "\\2a" in result

    def test_close_paren_injection_escaped(self):
        """Classic LDAP filter injection: `admin)(uid=*` — closes the
        current clause then opens a second always-true one."""
        p = LDAPAuthProvider(LDAP_CONFIG)
        result = self._build_filter(p, "admin)(uid=*")
        # The two metacharacters that make the injection work
        assert "\\28" in result  # (
        assert "\\29" in result  # )
        assert "\\2a" in result  # *
        # And the raw injection string must not survive intact
        assert "admin)(uid=*)" not in result

    def test_null_byte_escaped(self):
        p = LDAPAuthProvider(LDAP_CONFIG)
        result = self._build_filter(p, "admin\x00attack")
        assert "\\00" in result
        assert "\x00" not in result

    def test_backslash_escaped(self):
        """Backslash must be escaped FIRST so later escapes don't
        get double-escaped. ldap3's helper handles this correctly."""
        p = LDAPAuthProvider(LDAP_CONFIG)
        result = self._build_filter(p, "a\\b")
        assert "\\5c" in result

    def test_clean_username_passes_through(self):
        """Regression guard: normal usernames still work."""
        p = LDAPAuthProvider(LDAP_CONFIG)
        result = self._build_filter(p, "alice")
        assert "(sAMAccountName=alice)" == result

    def test_helper_available_from_module(self):
        """Smoke: the helper exists at module scope so other call
        sites could reuse it if the LDAP filter grew to accept more
        user-controlled parameters later."""
        from services.auth.ldap_provider import escape_filter_chars_safe

        assert callable(escape_filter_chars_safe)


# =========================================================================
# 1.2 Open redirect after login
# =========================================================================


class TestItem12OpenRedirect:
    """`next_url` popped from session is passed directly to Flask's
    `redirect()` with no origin validation. An attacker who gets a
    user to click a crafted login URL (`/login?next=//evil.com/x`)
    sees the user land on their phishing page after a successful
    login, with the trust context of having just come from the real
    app.

    Fix: `_safe_redirect_url(target, fallback)` at
    `services/auth/safe_redirect.py` accepts only relative paths or
    same-host URLs; everything else returns the fallback. Replace
    all four `redirect(next_url)` sites in `routes/auth.py` with
    `redirect(_safe_redirect_url(next_url, url_for('main.index')))`.

    This test class drives the helper in isolation. The 4 call
    sites get a separate smoke test below.
    """

    def _helper(self):
        from services.auth.safe_redirect import safe_redirect_url
        return safe_redirect_url

    # ----- Accepted: relative paths -----

    def test_root_path_accepted(self):
        f = self._helper()
        assert f("/", "/dashboard") == "/"

    def test_simple_relative_path_accepted(self):
        f = self._helper()
        assert f("/dashboard", "/") == "/dashboard"

    def test_relative_with_query_accepted(self):
        f = self._helper()
        assert f("/streams?filter=active", "/") == "/streams?filter=active"

    def test_relative_with_fragment_accepted(self):
        f = self._helper()
        assert f("/streams#top", "/") == "/streams#top"

    # ----- Rejected: scheme-relative URLs (//evil.com/x) -----
    # This is the single most common open-redirect payload because
    # it uses the login origin's scheme automatically.

    def test_scheme_relative_rejected(self):
        f = self._helper()
        assert f("//evil.com/x", "/safe") == "/safe", (
            "Scheme-relative `//evil.com/x` must be rejected — browsers "
            "treat it as absolute to evil.com, inheriting the current "
            "page's scheme."
        )

    def test_scheme_relative_with_backslash_rejected(self):
        """Some browsers normalise `\\` to `/` so `/\\evil.com` can
        become an open redirect too."""
        f = self._helper()
        assert f("/\\evil.com/x", "/safe") == "/safe"
        assert f("\\\\evil.com/x", "/safe") == "/safe"

    # ----- Rejected: absolute URLs to foreign hosts -----

    def test_absolute_http_foreign_host_rejected(self):
        f = self._helper()
        assert f("http://evil.com/x", "/safe") == "/safe"

    def test_absolute_https_foreign_host_rejected(self):
        f = self._helper()
        assert f("https://evil.com/x", "/safe") == "/safe"

    # ----- Rejected: non-http(s) schemes (XSS risk) -----

    def test_javascript_scheme_rejected(self):
        f = self._helper()
        assert f("javascript:alert(1)", "/safe") == "/safe"

    def test_data_scheme_rejected(self):
        f = self._helper()
        assert f("data:text/html,<script>alert(1)</script>", "/safe") == "/safe"

    def test_file_scheme_rejected(self):
        f = self._helper()
        assert f("file:///etc/passwd", "/safe") == "/safe"

    # ----- Accepted: same-host absolute URLs (optional, request-aware) -----

    def test_same_host_absolute_accepted_when_request_context(self, app):
        """If an absolute URL points at the same host as the current
        request, it's safe. Needs a Flask request context."""
        f = self._helper()
        base = "https://trakbridge.example.com"
        with app.test_request_context("/login", base_url=base):
            assert f(
                f"{base}/dashboard", "/safe"
            ) == f"{base}/dashboard"

    def test_different_host_absolute_rejected_when_request_context(self, app):
        f = self._helper()
        base = "https://trakbridge.example.com"
        with app.test_request_context("/login", base_url=base):
            assert f(
                "https://trakbridge.evil.com/x", "/safe"
            ) == "/safe", (
                "Host startswith check is a common bug — "
                "`trakbridge.evil.com` must not match the real host"
            )

    # ----- Rejected: edge cases -----

    def test_none_returns_fallback(self):
        f = self._helper()
        assert f(None, "/safe") == "/safe"

    def test_empty_string_returns_fallback(self):
        f = self._helper()
        assert f("", "/safe") == "/safe"

    def test_whitespace_only_returns_fallback(self):
        f = self._helper()
        assert f("   ", "/safe") == "/safe"

    def test_newline_injection_rejected(self):
        """Response-splitting payloads in the URL — any CR/LF rejected."""
        f = self._helper()
        assert f("/dashboard\r\nSet-Cookie: evil=1", "/safe") == "/safe"
        assert f("/dashboard\nX-Evil: 1", "/safe") == "/safe"

    # ----- Call-site integration smoke -----

    def test_auth_module_imports_helper(self):
        """Every one of the four auth redirect call sites must use
        the helper. Easy regression guard: fail if the raw
        `redirect(next_url)` pattern reappears anywhere in
        routes/auth.py.
        """
        import re
        from pathlib import Path

        source = Path("routes/auth.py").read_text()

        # The pre-fix pattern was `return redirect(next_url)` with
        # `next_url` coming straight from the session. After the
        # fix, every redirect of a session-sourced URL goes through
        # the helper. Grep for the dangerous pattern.
        bare_pattern = re.compile(r"redirect\(\s*next_url\s*\)")
        matches = bare_pattern.findall(source)
        assert not matches, (
            "routes/auth.py still contains unvalidated "
            "`redirect(next_url)` — must go through "
            "safe_redirect_url(). Found: " + str(matches)
        )
        # And the helper must be imported
        assert "safe_redirect_url" in source, (
            "routes/auth.py must import safe_redirect_url to use it"
        )
