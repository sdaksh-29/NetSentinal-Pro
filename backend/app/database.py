"""
NetSentinel Pro — database layer (SQLite + SQLAlchemy 2.x).

* WAL journal mode for concurrent readers + one writer.
* Foreign keys enforced on every connection.
* Idempotent schema initialisation (``create_all``) with a versioned
  migration hook based on ``PRAGMA user_version``.
"""

from __future__ import annotations

import logging
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sqlalchemy import URL, create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

logger = logging.getLogger("netsentinel.db")

#: Increment when the schema changes and add a step to ``MIGRATIONS``.
SCHEMA_VERSION = 1


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


def _sqlite_pragmas(dbapi_connection, _record) -> None:  # pragma: no cover - trivial
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.execute("PRAGMA busy_timeout=10000")
    cursor.close()


# Migration steps: {target_version: callable(connection)}.  Version 1 is the
# initial schema created by ``create_all`` so it needs no step.
MIGRATIONS: dict[int, callable] = {}


class Database:
    """Owns the SQLAlchemy engine and session factory."""

    def __init__(self, db_path: Path):
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # URL.create avoids escaping problems with spaces or special characters in Windows paths.
        self.engine: Engine = create_engine(
            URL.create("sqlite", database=str(self.path)),
            connect_args={"check_same_thread": False, "timeout": 15},
            pool_pre_ping=True,
        )
        event.listen(self.engine, "connect", _sqlite_pragmas)
        self._session_factory = sessionmaker(
            bind=self.engine, expire_on_commit=False, autoflush=False
        )

    # ── schema ──────────────────────────────────────────────────────────
    def init_schema(self) -> int:
        """Create missing tables and apply pending migrations. Returns schema version."""
        from . import models  # noqa: F401  (registers the models)

        Base.metadata.create_all(self.engine)
        with self.engine.begin() as conn:
            current = int(conn.exec_driver_sql("PRAGMA user_version").scalar() or 0)
            if current == 0:
                # Fresh database created by create_all above.
                current = SCHEMA_VERSION
            for version in sorted(MIGRATIONS):
                if version > current:
                    logger.info("Applying database migration to version %s", version)
                    MIGRATIONS[version](conn)
                    current = version
            conn.exec_driver_sql(f"PRAGMA user_version = {int(max(current, SCHEMA_VERSION))}")
        return self.schema_version()

    def schema_version(self) -> int:
        with self.engine.connect() as conn:
            return int(conn.exec_driver_sql("PRAGMA user_version").scalar() or 0)

    # ── sessions ────────────────────────────────────────────────────────
    @contextmanager
    def session(self) -> Iterator[Session]:
        """Transactional scope: commit on success, rollback on error."""
        db = self._session_factory()
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def new_session(self) -> Session:
        return self._session_factory()

    # ── diagnostics ─────────────────────────────────────────────────────
    def size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(self.path) + suffix)
            if candidate.exists():
                total += candidate.stat().st_size
        return total

    def check(self) -> dict:
        """Lightweight health check used by ``/api/health``."""
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return {"status": "ok", "path": str(self.path), "size_bytes": self.size_bytes(), "message": None}
        except Exception as exc:  # pragma: no cover - depends on disk state
            logger.exception("Database health check failed")
            return {"status": "error", "path": str(self.path), "size_bytes": 0, "message": str(exc)}

    def dispose(self) -> None:
        self.engine.dispose()
