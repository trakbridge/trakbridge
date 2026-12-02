# ABOUTME: Safe redirect-URL validation preventing open-redirect attacks.
# ABOUTME: Accepts only same-host or relative paths; rejects everything else.
"""Open-redirect prevention (cleanup_spec.md 1.2).

Any time the application reads a URL from a user-controllable source
(query string, session, form field) and hands it to Flask's
``redirect()``, an attacker who gets a user to click a crafted login
URL can land them on a phishing page after a successful login — the
victim's browser treats the final page as having come from the real
app, which is exactly the trust context phishing needs.

``safe_redirect_url(target, fallback)`` is the one chokepoint every
such redirect must go through. It accepts:

- Relative paths starting with ``/`` (and NOT ``//`` or ``/\\``)
- Absolute URLs whose host matches the current request's host

and rejects everything else, returning ``fallback`` instead.

Reject-list:

- ``None``, empty, or whitespace-only strings
- Scheme-relative URLs like ``//evil.com/x`` (browser treats as
  absolute to evil.com; the single most common open-redirect payload)
- URLs with a different host than the current request
- Non-``http(s)`` schemes (``javascript:``, ``data:``, ``file:``, …)
- Any URL containing CR or LF (header-splitting payloads)
- Backslash-starts that some browsers normalise to ``/`` (``/\\evil.com``)
"""

from urllib.parse import urlparse

from flask import request


def safe_redirect_url(target: str | None, fallback: str) -> str:
    """Return a validated redirect URL, falling back when unsafe.

    Args:
        target: The candidate URL, usually from session or a query
            parameter. Can be ``None``.
        fallback: The URL to return when ``target`` is unsafe or
            missing. Caller is responsible for supplying something
            known-safe (typically ``url_for("main.index")``).

    Returns:
        Either ``target`` (if judged safe) or ``fallback``.

    The function is request-aware when a Flask request context is
    active — same-host absolute URLs are then accepted. Without a
    request context, only relative paths pass.
    """
    if not target or not target.strip():
        return fallback

    # Reject CR/LF — header-splitting payloads smuggled through URL
    # fields can inject new HTTP response headers.
    if "\r" in target or "\n" in target:
        return fallback

    # Reject scheme-relative URLs explicitly. urlparse happily parses
    # ``//evil.com/x`` as (scheme='', netloc='evil.com', path='/x'),
    # which browsers resolve to the current scheme. We never want it.
    # Also reject the ``\\evil.com`` and ``/\\evil.com`` variants that
    # some browsers normalise.
    if target.startswith("//") or target.startswith("\\\\"):
        return fallback
    if target.startswith("/\\") or target.startswith("\\/"):
        return fallback

    parsed = urlparse(target)

    # Non-http(s) schemes: javascript:, data:, file:, mailto: etc.
    if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
        return fallback

    # Relative path (no scheme, no netloc) that begins with /
    if not parsed.scheme and not parsed.netloc:
        if target.startswith("/"):
            return target
        return fallback

    # Absolute URL — only safe if the host matches the current request
    try:
        current_host = request.host
    except RuntimeError:
        # No request context — refuse absolute URLs because we have
        # no way to compare hosts.
        return fallback

    if parsed.netloc.lower() == current_host.lower():
        return target

    return fallback
