"""Database engine and session handling (SQLAlchemy 2.x).

PostgreSQL in normal use; any SQLAlchemy URL works, which the test suite uses
to run against a throwaway SQLite file."""

from __future__ import annotations

import re
from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import BigInteger, Integer, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import get_settings


class Base(DeclarativeBase):
    pass


# ---- what tools write must always be storable ------------------------------
# Tool output is not under our control. PostgreSQL refuses a zero byte or half
# a surrogate pair in text, text longer than its column and integers beyond 32
# bits, and one such value would lose every result saved with it. SQLite (the
# tests' default) accepts them all, so this can only be seen on PostgreSQL.
_UNSTORABLE = re.compile("[\x00\ud800-\udfff]")
_INT_MAX = 2**31 - 1


def _storable(value):
    if isinstance(value, str):
        return _UNSTORABLE.sub("\ufffd", value)
    if isinstance(value, dict):
        return {_storable(k): _storable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_storable(v) for v in value]
    return value


def _fit_row(mapper, _connection, row) -> None:
    for prop in mapper.column_attrs:
        value = row.__dict__.get(prop.key)
        if value is None:
            continue
        kind, new = prop.columns[0].type, value
        if isinstance(value, str):
            if _UNSTORABLE.search(value):
                new = _storable(value)
            limit = getattr(kind, "length", None)
            if limit and len(new) > limit:
                new = new[:limit - 1] + "\u2026"
        elif isinstance(value, (dict, list)):
            new = _storable(value)
        elif isinstance(value, int) and not isinstance(value, bool):
            if isinstance(kind, Integer) and not isinstance(kind, BigInteger) and abs(value) > _INT_MAX:
                new = None if prop.columns[0].nullable else (_INT_MAX if value > 0 else -_INT_MAX)
        if new is not value and new != value:
            setattr(row, prop.key, new)


event.listen(Base, "before_insert", _fit_row, propagate=True)
event.listen(Base, "before_update", _fit_row, propagate=True)


_engine = None
_SessionLocal = None


def _build_engine(url: str):
    # Every session works in UTC, so stored and returned times never depend on
    # the database server's own time zone.
    kwargs = {"pool_pre_ping": True, "connect_args": {"options": "-c timezone=UTC"}}
    if url.startswith("sqlite"):
        kwargs = {"connect_args": {"check_same_thread": False}}
    engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

    return engine


def get_engine():
    global _engine, _SessionLocal
    if _engine is None:
        _engine = _build_engine(get_settings().database_url)
        _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False)
    return _engine


def reset_engine():
    """Drop the cached engine (used by tests after changing settings)."""
    global _engine, _SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _SessionLocal = None


def init_db() -> None:
    from . import models  # noqa: F401  (register tables)

    engine = get_engine()
    if engine.dialect.name == "postgresql":
        # The API and the worker start together; serialise table creation so
        # they can't both try to create the same table at the same moment.
        from sqlalchemy import text

        with engine.begin() as conn:
            conn.execute(text("SELECT pg_advisory_xact_lock(1466195025)"))
            Base.metadata.create_all(conn)
    else:
        Base.metadata.create_all(engine)


@contextmanager
def session_scope() -> Iterator[Session]:
    get_engine()
    session = _SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_session() -> Iterator[Session]:
    """FastAPI dependency."""
    with session_scope() as s:
        yield s
