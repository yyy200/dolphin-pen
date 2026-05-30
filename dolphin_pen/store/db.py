"""Database engine, session factory, and schema initialisation helpers.

Usage example::

    from dolphin_pen.store.db import get_engine, get_session, init_db

    engine = get_engine()
    init_db(engine)

    with get_session(engine) as session:
        session.add(some_orm_object)
        session.commit()
"""

from __future__ import annotations

import os
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

import structlog
from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session

from dolphin_pen.store.models import Base

__all__ = [
    "get_engine",
    "get_session",
    "init_db",
]

log = structlog.get_logger(__name__)

_DEFAULT_DB_PATH = Path.home() / ".dolphin_pen" / "db.sqlite"


def get_engine(db_path: Path | None = None) -> Engine:
    """Create and return a SQLAlchemy engine for the dolphin_pen SQLite database.

    Resolution order for the database path:

    1. The ``db_path`` argument (if provided).
    2. The ``DOLPHIN_PEN_DB`` environment variable (if set).
    3. ``~/.dolphin-pen/db.sqlite`` (default).

    Parent directories are created automatically if they do not exist.

    Args:
        db_path: Explicit filesystem path to the SQLite file.  When *None*
            the path is resolved from the environment or the default location.

    Returns:
        A configured :class:`sqlalchemy.Engine` instance.
    """
    if db_path is None:
        env_val = os.environ.get("DOLPHIN_PEN_DB")
        db_path = Path(env_val) if env_val else _DEFAULT_DB_PATH

    db_path = db_path.expanduser().resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)

    url = f"sqlite:///{db_path}"
    log.debug("db.engine.create", url=url)
    return create_engine(url, echo=False)


@contextmanager
def get_session(engine: Engine) -> Generator[Session, None, None]:
    """Yield a :class:`sqlalchemy.orm.Session` that auto-closes on exit.

    Intended to be used as a context manager::

        with get_session(engine) as session:
            session.add(obj)
            session.commit()

    The session is rolled back automatically if an unhandled exception
    propagates out of the ``with`` block, then closed regardless.

    Args:
        engine: A SQLAlchemy engine (obtained from :func:`get_engine`).

    Yields:
        An open :class:`~sqlalchemy.orm.Session` bound to *engine*.
    """
    with Session(engine) as session:
        yield session


def init_db(engine: Engine) -> None:
    """Create all ORM-mapped tables if they do not already exist.

    This is a lightweight alternative to running Alembic migrations and is
    useful in tests and first-run bootstrap scenarios.  It is idempotent —
    calling it multiple times on the same database is safe.

    Args:
        engine: A SQLAlchemy engine whose target database should be
            initialised.
    """
    log.debug("db.init", engine=str(engine.url))
    Base.metadata.create_all(engine)
