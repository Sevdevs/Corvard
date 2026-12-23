"""Authorisation gating.

Nothing reaches a scanning tool unless the target falls inside the scope of
an engagement that is active today. The check runs when a scan is submitted
and again inside the worker immediately before execution, so an engagement
deactivated while a scan sits in the queue still blocks it."""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import local_zone
from .models import Engagement

_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def normalize_target(value: str) -> str:
    """Reduce a URL / host / IP / CIDR to the bare lower-case host part."""
    value = (value or "").strip()
    if "://" in value:
        value = urlsplit(value).hostname or ""
    elif value.startswith("["):
        # Bracketed IPv6 literal, optionally with a port: [::1] or [::1]:8765.
        # Take what's inside the brackets and drop any trailing :port.
        value = value[1:].split("]", 1)[0]
    elif "/" in value and not _looks_like_cidr(value):
        value = value.split("/", 1)[0]
    if value.count(":") == 1 and not value.startswith("["):
        value = value.split(":", 1)[0]  # host:port (IPv4/hostname only; IPv6 has >1 colon)
    return value.strip(".").strip("[]").lower()


def target_port(value: str) -> int | None:
    """The port typed as part of a target (http://host:9000, host:9000), if any."""
    value = (value or "").strip()
    if "://" not in value:
        if value.count(":") != 1 and not value.startswith("["):
            return None  # a bare IPv6 address has no port
        value = "//" + value
    try:
        return urlsplit(value).port or None
    except ValueError:
        return None


def _looks_like_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def is_valid_target(value: str) -> bool:
    host = normalize_target(value)
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if _looks_like_cidr(host):
        return False  # tools here operate on single hosts, not ranges
    return bool(_HOST_RE.match(host))


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(normalize_target(value))
        return True
    except ValueError:
        return False


def is_loopback(value: str) -> bool:
    host = normalize_target(value)
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def url_host(host: str) -> str:
    """A host the way a URL or host:port needs it: IPv6 goes in brackets."""
    return f"[{host}]" if ":" in host else host


def target_matches(target: str, scope_entry: str) -> bool:
    target = normalize_target(target)
    raw_scope = (scope_entry or "").strip().lower()
    if not target or not raw_scope:
        return False
    if "://" in raw_scope:
        raw_scope = urlsplit(raw_scope).hostname or ""
    raw_scope = raw_scope.strip(".")

    try:
        addr = ipaddress.ip_address(target)
    except ValueError:
        addr = None

    if addr is not None:
        try:
            net = ipaddress.ip_network(raw_scope, strict=False)
        except ValueError:
            return False
        return addr.version == net.version and addr in net

    # Hostname target: exact host, or subdomain of a domain in scope.
    # "*.example.com" and "example.com" both cover subdomains.
    if "/" in raw_scope:
        return False
    if raw_scope.startswith("*."):
        raw_scope = raw_scope[2:]
    return target == raw_scope or target.endswith("." + raw_scope)


def local_today() -> dt.date:
    """Today on this PC's calendar. The containers' own clock is UTC, which is
    a different day for the first (or last) hours of every day."""
    return dt.datetime.now(local_zone()).date()


def engagement_is_current(e: Engagement, today: dt.date | None = None) -> bool:
    today = today or local_today()
    if not e.active:
        return False
    if e.start_date and e.start_date > today:
        return False
    if e.end_date and e.end_date < today:
        return False
    return True


def matching_engagements(session: Session, target: str) -> list[Engagement]:
    rows = session.scalars(select(Engagement).where(Engagement.active.is_(True))).all()
    return [
        e
        for e in rows
        if engagement_is_current(e) and any(target_matches(target, s) for s in (e.scope or []))
    ]
