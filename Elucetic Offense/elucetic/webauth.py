"""Authenticated web-app testing: a tool-agnostic HTTP-auth model.

Every scanner Elucetic drives at a live web service (httpx, katana, Nuclei, ffuf,
gowitness) accepts the same thing — extra HTTP request headers — so
"authenticated testing" reduces to one idea: a validated set of headers that
each web engine sends on every request. A session cookie, a bearer/JWT token
and an API-key header all collapse to that single representation, so there is
one place to validate and one place to redact.

This module is pure: it builds and validates the header list, and it redacts
secret header values out of anything that gets persisted or shown (the audit
log's command field, the API's echo of scan options). The actual credentials
are supplied by the operator for a target their engagement already authorises
— Elucetic never discovers or guesses them.
"""

from __future__ import annotations

import re

# RFC 7230 header field-name token. A value may hold most printable bytes but
# never a CR or LF (that would let a crafted value inject a second header or
# break out of the argument), and we reject other C0 control characters too.
_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

MAX_HEADERS = 20
MAX_HEADER_LEN = 8192
REDACTED = "<redacted>"


def _check_value(value: str, what: str) -> str:
    value = value.strip()
    if not value:
        raise ValueError(f"The {what} value is empty.")
    if _CTRL_RE.search(value):
        raise ValueError(f"The {what} value contains a control character (newlines are not allowed).")
    if len(value) > MAX_HEADER_LEN:
        raise ValueError(f"The {what} value is too long (limit {MAX_HEADER_LEN} characters).")
    return value


def _header_from_line(line: str) -> tuple[str, str]:
    """Split a raw 'Name: value' line into a validated (name, value)."""
    if _CTRL_RE.search(line):
        raise ValueError("A custom header contains a control character (newlines are not allowed).")
    if ":" not in line:
        raise ValueError(f"Custom header {line!r} must be in 'Name: value' form.")
    name, value = line.split(":", 1)
    name, value = name.strip(), value.strip()
    if not _NAME_RE.match(name):
        raise ValueError(f"Custom header name {name!r} is not a valid HTTP header name.")
    if not value:
        raise ValueError(f"Custom header {name!r} has no value.")
    if len(line) > MAX_HEADER_LEN:
        raise ValueError(f"Custom header {name!r} is too long (limit {MAX_HEADER_LEN} characters).")
    return name, value


def normalize_auth(raw) -> list[str]:
    """Turn an operator's auth block into a validated list of header lines.

    Accepts a dict with any of:
      - ``bearer``:  a token            -> ``Authorization: Bearer <token>``
      - ``cookie``:  a cookie string    -> ``Cookie: <string>``
      - ``headers``: a list of raw 'Name: value' lines, or one newline- or
                     comma-free string (for API keys and other custom headers)

    Returns ``[]`` for ``None``/empty/non-dict. Raises ``ValueError`` with an
    operator-facing message on anything malformed. The order is stable:
    Authorization, Cookie, then custom headers as given.
    """
    if not raw:
        return []
    if not isinstance(raw, dict):
        raise ValueError("Authentication must be an object with bearer, cookie and/or headers.")

    headers: list[str] = []
    seen_names: set[str] = set()

    def add(name: str, value: str) -> None:
        key = name.lower()
        if key in seen_names:
            raise ValueError(f"Duplicate authentication header {name!r}.")
        seen_names.add(key)
        headers.append(f"{name}: {value}")

    bearer = raw.get("bearer")
    if bearer:
        if not isinstance(bearer, str):
            raise ValueError("The bearer token must be a string.")
        token = _check_value(bearer, "bearer token")
        # Let the operator paste either the bare token or 'Bearer <token>'.
        if token.lower().startswith("bearer "):
            token = token[len("bearer "):].strip()
        add("Authorization", f"Bearer {token}")

    cookie = raw.get("cookie")
    if cookie:
        if not isinstance(cookie, str):
            raise ValueError("The cookie must be a string.")
        add("Cookie", _check_value(cookie, "cookie"))

    extra = raw.get("headers")
    if extra:
        if isinstance(extra, str):
            extra = [extra]
        if not isinstance(extra, list):
            raise ValueError("Custom headers must be a list of 'Name: value' lines.")
        for item in extra:
            if not isinstance(item, str) or not item.strip():
                continue
            name, value = _header_from_line(item)
            add(name, value)

    if len(headers) > MAX_HEADERS:
        raise ValueError(f"Too many authentication headers (limit {MAX_HEADERS}).")
    return headers


def secret_values(headers: list[str]) -> list[str]:
    """The sensitive half (the value) of each header line, longest first so a
    value that is a substring of another is redacted correctly."""
    values: list[str] = []
    for h in headers:
        _, _, value = h.partition(": ")
        value = value.strip()
        if value:
            values.append(value)
    return sorted(set(values), key=len, reverse=True)


def redact_command(cmd: list[str], headers: list[str]) -> list[str]:
    """A copy of a tool command line with every auth header value replaced by
    ``<redacted>``, so a session cookie or token never reaches the audit log
    or the command shown in the UI. Matches the whole 'Name: value' argument
    and also any argument that merely contains a secret value."""
    if not headers:
        return list(cmd)
    header_set = set(headers)
    values = secret_values(headers)
    out: list[str] = []
    for arg in cmd:
        if arg in header_set:
            name, _, _ = arg.partition(": ")
            out.append(f"{name}: {REDACTED}")
            continue
        redacted = arg
        for v in values:
            if v and v in redacted:
                redacted = redacted.replace(v, REDACTED)
        out.append(redacted)
    return out


def redact_text(text: str, headers: list[str]) -> str:
    """Take session cookies and tokens out of something a tool wrote. Nuclei,
    for one, prints the full request it made, credentials included. Each
    cookie, and a token without its "Bearer", is also matched on its own;
    values too short to be a secret are left alone, or ordinary text would be
    cut to pieces."""
    if not text or not headers:
        return text
    secrets: set[str] = set()
    for h in headers:
        name, _, value = h.partition(":")
        value = value.strip()
        parts = [value]
        if name.strip().lower() == "cookie":
            parts += [c.partition("=")[2].strip() for c in value.split(";")]
        elif " " in value:
            parts.append(value.split(" ", 1)[1].strip())
        secrets.update(p for p in parts if len(p) >= 6)
    for secret in sorted(secrets, key=len, reverse=True):
        text = text.replace(secret, REDACTED)
    return text


def redacted_options(options) -> dict:
    """A shallow copy of a scan's options with the auth block reduced to a
    non-secret summary, for the API/report echo. Names the headers that will
    be sent without revealing their values."""
    if not isinstance(options, dict) or "auth" not in options:
        return options if isinstance(options, dict) else {}
    out = dict(options)
    try:
        headers = normalize_auth(options.get("auth"))
    except ValueError:
        headers = []
    names = [h.split(":", 1)[0] for h in headers]
    out["auth"] = {"headers": names, "header_count": len(names)}
    return out
