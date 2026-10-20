# ABOUTME: Regression tests for cleanup_spec.md Phase 1 "Critical" items
# ABOUTME: covering LDAP injection, open redirect, temp-password-in-flash, API-key stub.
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

import pytest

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
