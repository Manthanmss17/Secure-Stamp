"""
Database connectivity & pooling helpers for SecureStamp (Section 6).
- Enforces SQLite WAL + busy_timeout=15000 + foreign_keys=ON to eliminate
  concurrent 'database is locked' errors in local/station caches.
- Provides Postgres pool readiness when DATABASE_URL is configured.
"""

import logging
import os
import sqlite3
from typing import Any, Optional

logger = logging.getLogger("securestamp.database")

_PG_POOL: Optional[Any] = None


def configure_sqlite_connection(conn: sqlite3.Connection) -> sqlite3.Connection:
    """Apply safe concurrency pragmas (WAL + busy_timeout + FK enforcement)."""
    try:
        conn.execute("PRAGMA busy_timeout=15000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
    except sqlite3.Error as exc:
        logger.warning("SQLite PRAGMA setup note: %s", exc)
    return conn


def connect_sqlite(
    db_path: str,
    *,
    isolation_level: Optional[str] = "",
    row_factory: Any = None,
) -> sqlite3.Connection:
    """Open a SQLite connection configured with WAL + 15s busy timeout."""
    conn = sqlite3.connect(db_path, timeout=15.0, isolation_level=isolation_level)
    if row_factory is not None:
        conn.row_factory = row_factory
    return configure_sqlite_connection(conn)


def get_postgres_pool() -> Optional[Any]:
    """
    Lazily initialize a psycopg_pool.ConnectionPool when DATABASE_URL is set.
    Returns None in offline/SQLite-only mode.
    """
    global _PG_POOL
    dsn = (os.environ.get("DATABASE_URL") or "").strip()
    if not dsn or not dsn.startswith(("postgres://", "postgresql://")):
        return None
    if _PG_POOL is not None:
        return _PG_POOL
    try:
        from psycopg_pool import ConnectionPool  # type: ignore

        min_sz = max(1, int(os.environ.get("PG_POOL_MIN_SIZE", "2")))
        max_sz = max(min_sz, int(os.environ.get("PG_POOL_MAX_SIZE", "20")))
        _PG_POOL = ConnectionPool(conninfo=dsn, min_size=min_sz, max_size=max_sz, open=True)
        return _PG_POOL
    except ImportError:
        logger.warning("DATABASE_URL is configured but psycopg_pool is not installed; using Supabase/SQLite adapter.")
        return None
    except Exception as exc:
        logger.error("Failed initializing PostgreSQL connection pool: %s", exc)
        return None


def check_database_readiness(sqlite_path: str) -> bool:
    """Verify primary SQLite WAL or Postgres pool responds cleanly."""
    pool = get_postgres_pool()
    if pool is not None:
        with pool.connection() as conn:
            conn.execute("SELECT 1")
        return True
    conn = connect_sqlite(sqlite_path)
    try:
        conn.execute("SELECT 1")
        return True
    finally:
        conn.close()
