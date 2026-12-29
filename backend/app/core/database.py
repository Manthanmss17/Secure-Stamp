"""
Database connectivity & pooling helpers for SecureStamp (Section 6 + D4).
- Enforces SQLite WAL + busy_timeout=15000 + foreign_keys=ON to eliminate
  concurrent 'database is locked' errors in local/station caches.
- Provides a transparent PostgreSQL adapter (`connect_sqlite` -> `psycopg_pool`)
  when `DATABASE_URL` is configured with `postgres://` / `postgresql://`.
"""

from contextlib import contextmanager
import logging
import os
import re
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

logger = logging.getLogger("securestamp.database")

_PG_POOL: Optional[Any] = None
_PG_POOL_DSN: str = ""

try:
    import psycopg  # type: ignore
    from psycopg import errors as _pg_errors  # type: ignore

    DB_INTEGRITY_ERRORS: Tuple[type, ...] = (sqlite3.IntegrityError, psycopg.IntegrityError)
    DB_OPERATIONAL_ERRORS: Tuple[type, ...] = (
        sqlite3.OperationalError,
        psycopg.OperationalError,
        _pg_errors.DatabaseError,
    )
except ImportError:
    psycopg = None  # type: ignore
    DB_INTEGRITY_ERRORS = (sqlite3.IntegrityError,)
    DB_OPERATIONAL_ERRORS = (sqlite3.OperationalError,)


_TABLE_PRIMARY_KEYS: Dict[str, Tuple[str, ...]] = {
    "print_operators": ("id",),
    "print_jobs": ("job_id",),
    "paper_blueprints": ("pattern_id",),
    "institute_users": ("user_id",),
    "departments": ("dept_code",),
    "teacher_subject_assignments": ("id",),
    "system_controls": ("control_key",),
    "department_subjects": ("id",),
    "auth_login_attempts": ("attempt_key",),
    "print_stations": ("station_id",),
    "revoked_session_jtis": ("jti",),
    "revoked_refresh_families": ("family_id",),
    "active_sessions": ("username",),
    "server_time_nonces": ("nonce",),
    "forensic_purge_challenges": ("challenge_id",),
    "consumed_test_previews": ("job_id",),
    "operator_violation_state": ("username",),
    "background_tasks": ("task_id",),
    "document_fingerprints": ("fingerprint_id",),
    "print_batches": ("batch_id",),
    "print_batch_attempts": ("attempt_id",),
    "forensic_investigations": ("investigation_id",),
    "forensic_evidence": ("evidence_id",),
    "question_fingerprints": ("question_fingerprint_id",),
    "questions": ("qid",),
    "question_envelopes": ("qid", "station_id"),
    "encrypted_questions": ("question_id",),
    "station_challenges": ("nonce",),
    "print_job_progress": ("job_id",),
}


class CompatRow:
    """
    Row wrapper mimicking ``sqlite3.Row`` semantics for PostgreSQL results:
    supports integer/slice indexing, column-name lookup (case-insensitive),
    sequence unpacking (``iter(row)`` yields values), and ``dict(row)`` via ``keys()``.
    """

    __slots__ = ("_keys", "_key_map", "_values")

    def __init__(self, keys: Sequence[str], values: Sequence[Any]):
        self._keys = tuple(str(k) for k in keys)
        self._values = tuple(values)
        self._key_map = {k.lower(): idx for idx, k in enumerate(self._keys)}

    def keys(self) -> Tuple[str, ...]:
        return self._keys

    def __len__(self) -> int:
        return len(self._values)

    def __iter__(self):
        return iter(self._values)

    def __getitem__(self, item: Any) -> Any:
        if isinstance(item, (int, slice)):
            return self._values[item]
        if isinstance(item, str):
            idx = self._key_map.get(item.lower())
            if idx is None:
                raise KeyError(item)
            return self._values[idx]
        raise TypeError(f"Invalid row index type: {type(item).__name__}")

    def __repr__(self) -> str:
        return f"CompatRow({dict(zip(self._keys, self._values))!r})"


_RE_BEGIN_MODE = re.compile(r"^\s*BEGIN\s+(?:IMMEDIATE|EXCLUSIVE|DEFERRED)\s*;?\s*$", re.IGNORECASE)
_RE_PRAGMA_TABLE_INFO = re.compile(r"^\s*PRAGMA\s+table_info\(\s*['\"]?([A-Za-z0-9_]+)['\"]?\s*\)\s*;?\s*$", re.IGNORECASE)
_RE_PRAGMA_ANY = re.compile(r"^\s*PRAGMA\s+", re.IGNORECASE)
_RE_SQLITE_MASTER = re.compile(
    r"SELECT\s+name\s+FROM\s+sqlite_master\s+WHERE\s+type\s*=\s*['\"]table['\"](?:\s+AND\s+name\s*=\s*(\?|'[^']+'|\"[^\"]+\"))?\s*;?",
    re.IGNORECASE,
)
_RE_INSERT_OR_IGNORE = re.compile(
    r"^(\s*INSERT)\s+OR\s+IGNORE\s+(INTO\s+.+?)(\s*;?\s*)$",
    re.IGNORECASE | re.DOTALL,
)
_RE_INSERT_OR_REPLACE = re.compile(
    r"^\s*INSERT\s+OR\s+REPLACE\s+INTO\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]+)\)\s*VALUES\s*(.+?)\s*;?\s*$",
    re.IGNORECASE | re.DOTALL,
)


def _replace_placeholders_outside_literals(sql: str, *, has_params: bool) -> str:
    """Convert SQLite `?` placeholders to `%s` outside single-quoted literals; escape literal `%` when parameterized."""
    out: List[str] = []
    in_single = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if in_single:
            if ch == "'" and i + 1 < n and sql[i + 1] == "'":
                out.append("''")
                i += 2
                continue
            if ch == "'":
                in_single = False
                out.append(ch)
            elif ch == "%" and has_params:
                out.append("%%")
            else:
                out.append(ch)
        else:
            if ch == "'":
                in_single = True
                out.append(ch)
            elif ch == "?":
                out.append("%s")
            elif ch == "%" and has_params:
                out.append("%%")
            else:
                out.append(ch)
        i += 1
    return "".join(out)


def translate_sqlite_sql_for_postgres(sql: str, *, has_params: bool = True) -> str:
    """Translate the application's SQLite SQL subset cleanly into PostgreSQL SQL."""
    raw = str(sql or "").strip()
    if not raw:
        return raw

    if _RE_BEGIN_MODE.match(raw):
        return "BEGIN"

    pragma_tbl = _RE_PRAGMA_TABLE_INFO.match(raw)
    if pragma_tbl:
        tbl_name = pragma_tbl.group(1)
        return (
            "SELECT (ordinal_position - 1) AS cid, column_name AS name, data_type AS type, "
            "CASE WHEN is_nullable = 'NO' THEN 1 ELSE 0 END AS notnull, "
            "column_default AS dflt_value, 0 AS pk "
            "FROM information_schema.columns "
            f"WHERE table_schema = current_schema() AND LOWER(table_name) = LOWER('{tbl_name}') "
            "ORDER BY ordinal_position"
        )

    if _RE_PRAGMA_ANY.match(raw):
        return "SELECT 1"

    m_master = _RE_SQLITE_MASTER.search(raw)
    if m_master:
        name_filter = m_master.group(1)
        extra = ""
        if name_filter:
            extra = f" AND LOWER(table_name) = LOWER({name_filter})"
        return (
            "SELECT table_name AS name FROM information_schema.tables "
            f"WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'{extra}"
        )

    upper_head = raw.lstrip().upper()
    if upper_head.startswith("CREATE TABLE") or upper_head.startswith("ALTER TABLE"):
        ddl = re.sub(r"\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b", "SERIAL PRIMARY KEY", raw, flags=re.IGNORECASE)
        ddl = re.sub(r"\bAUTOINCREMENT\b", "", ddl, flags=re.IGNORECASE)
        ddl = re.sub(r"\bBLOB\b", "BYTEA", ddl, flags=re.IGNORECASE)
        return _replace_placeholders_outside_literals(ddl, has_params=has_params)

    m_ignore = _RE_INSERT_OR_IGNORE.match(raw)
    if m_ignore:
        rewritten = f"{m_ignore.group(1)} {m_ignore.group(2)} ON CONFLICT DO NOTHING"
        return _replace_placeholders_outside_literals(rewritten, has_params=has_params)

    m_replace = _RE_INSERT_OR_REPLACE.match(raw)
    if m_replace:
        table = m_replace.group(1).strip()
        col_list = [c.strip() for c in m_replace.group(2).split(",") if c.strip()]
        values_part = m_replace.group(3).strip()
        tbl_l = table.lower()
        if tbl_l == "paper_blueprints" and "pattern_id" not in col_list and "subject" in col_list:
            pk_cols = ("subject",)
        else:
            pk_cols = _TABLE_PRIMARY_KEYS.get(tbl_l, (col_list[0],))
        pk_set = {c.lower() for c in pk_cols}
        update_cols = [c for c in col_list if c.lower() not in pk_set]
        if update_cols:
            set_clause = ", ".join(f"{c} = EXCLUDED.{c}" for c in update_cols)
            conflict_sql = f"ON CONFLICT ({', '.join(pk_cols)}) DO UPDATE SET {set_clause}"
        else:
            conflict_sql = f"ON CONFLICT ({', '.join(pk_cols)}) DO NOTHING"
        rewritten = f"INSERT INTO {table} ({', '.join(col_list)}) VALUES {values_part} {conflict_sql}"
        return _replace_placeholders_outside_literals(rewritten, has_params=has_params)

    return _replace_placeholders_outside_literals(raw, has_params=has_params)


class _PostgresCompatCursor:
    def __init__(self, pg_cursor: Any, *, use_compat_row: bool = False):
        self._cur = pg_cursor
        self._use_compat_row = use_compat_row

    @property
    def rowcount(self) -> int:
        return int(getattr(self._cur, "rowcount", -1))

    @property
    def description(self) -> Any:
        return getattr(self._cur, "description", None)

    def _wrap_row(self, row: Any) -> Any:
        if row is None or not self._use_compat_row:
            return row
        desc = self._cur.description
        if not desc:
            return row
        cols = [col.name if hasattr(col, "name") else str(col[0]) for col in desc]
        return CompatRow(cols, row)

    def execute(self, sql: str, params: Any = None) -> "_PostgresCompatCursor":
        has_params = params is not None and (not isinstance(params, (tuple, list)) or len(params) > 0)
        pg_sql = translate_sqlite_sql_for_postgres(sql, has_params=has_params)
        if has_params:
            self._cur.execute(pg_sql, params)
        else:
            self._cur.execute(pg_sql)
        return self

    def executemany(self, sql: str, seq_of_params: Iterable[Any]) -> "_PostgresCompatCursor":
        pg_sql = translate_sqlite_sql_for_postgres(sql, has_params=True)
        self._cur.executemany(pg_sql, seq_of_params)
        return self

    def fetchone(self) -> Any:
        return self._wrap_row(self._cur.fetchone())

    def fetchall(self) -> List[Any]:
        rows = self._cur.fetchall()
        if not self._use_compat_row:
            return list(rows)
        desc = self._cur.description
        if not desc:
            return list(rows)
        cols = [col.name if hasattr(col, "name") else str(col[0]) for col in desc]
        return [CompatRow(cols, r) for r in rows]

    def fetchmany(self, size: Optional[int] = None) -> List[Any]:
        rows = self._cur.fetchmany(size) if size is not None else self._cur.fetchmany()
        if not self._use_compat_row:
            return list(rows)
        desc = self._cur.description
        if not desc:
            return list(rows)
        cols = [col.name if hasattr(col, "name") else str(col[0]) for col in desc]
        return [CompatRow(cols, r) for r in rows]

    def close(self) -> None:
        self._cur.close()


class _PostgresCompatConnection:
    """
    Minimal DB-API / ``sqlite3.Connection`` wrapper backed by a pooled ``psycopg.Connection``.
    Handles transaction control, ``row_factory`` -> ``CompatRow`` mapping, and clean pool return.
    """

    def __init__(self, pool: Any, row_factory: Any = None):
        self._pool = pool
        self._conn = pool.getconn()
        self.row_factory = row_factory
        self._closed = False

    def cursor(self) -> _PostgresCompatCursor:
        return _PostgresCompatCursor(self._conn.cursor(), use_compat_row=(self.row_factory is not None))

    def execute(self, sql: str, params: Any = None) -> _PostgresCompatCursor:
        cur = self.cursor()
        return cur.execute(sql, params)

    def executemany(self, sql: str, seq_of_params: Iterable[Any]) -> _PostgresCompatCursor:
        cur = self.cursor()
        return cur.executemany(sql, seq_of_params)

    def commit(self) -> None:
        if not self._closed:
            self._conn.commit()

    def rollback(self) -> None:
        if not self._closed:
            self._conn.rollback()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if not getattr(self._conn, "closed", False):
                try:
                    self._conn.rollback()
                except Exception:
                    pass
                self._pool.putconn(self._conn)
        except Exception as exc:
            logger.debug("PostgreSQL pool return note: %s", exc)

    def __enter__(self) -> "_PostgresCompatConnection":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if exc_type is not None:
            self.rollback()
        else:
            self.commit()
        self.close()


@contextmanager
def postgres_advisory_lock(lock_id: int):
    """Acquire a Postgres session/transaction-scoped advisory lock when PostgreSQL is active."""
    pool = get_postgres_pool()
    if pool is None:
        yield None
        return
    with pool.connection() as conn:
        conn.execute("SELECT pg_advisory_lock(%s)", (int(lock_id),))
        conn.commit()
        try:
            yield conn
        finally:
            try:
                conn.rollback()
            except Exception:
                pass
            conn.execute("SELECT pg_advisory_unlock(%s)", (int(lock_id),))
            conn.commit()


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
) -> Any:
    """
    Open a database connection.
    - If `DATABASE_URL` points to PostgreSQL, returns a pooled PostgreSQL compatibility connection.
    - Otherwise opens SQLite configured with WAL + 15s busy timeout.
    """
    pool = get_postgres_pool()
    if pool is not None:
        return _PostgresCompatConnection(pool, row_factory=row_factory)
    clean_path = (db_path or "").strip() or "./vault.db"
    if clean_path != ":memory:" and not clean_path.startswith("file:"):
        parent = os.path.dirname(os.path.abspath(clean_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(clean_path, timeout=15.0, isolation_level=isolation_level)
    if row_factory is not None:
        conn.row_factory = row_factory
    return configure_sqlite_connection(conn)


def get_postgres_pool() -> Optional[Any]:
    """
    Lazily initialize a psycopg_pool.ConnectionPool when DATABASE_URL is set.
    Enforces bounded connect/pool/reconnect timeouts and TCP keepalives so a
    Postgres network partition fails closed quickly rather than hanging 30-60s.
    Returns None in offline/SQLite-only mode.
    """
    global _PG_POOL, _PG_POOL_DSN
    dsn = (os.environ.get("DATABASE_URL") or "").strip()
    if not dsn or not dsn.startswith(("postgres://", "postgresql://")):
        if _PG_POOL is not None:
            try:
                _PG_POOL.close()
            except Exception:
                pass
            _PG_POOL = None
            _PG_POOL_DSN = ""
        return None

    min_sz = max(1, int(os.environ.get("PG_POOL_MIN_SIZE", "2")))
    max_sz = max(min_sz, int(os.environ.get("PG_POOL_MAX_SIZE", "20")))
    connect_timeout = max(1, int(os.environ.get("PG_CONNECT_TIMEOUT", "3")))
    pool_timeout = max(0.5, float(os.environ.get("PG_POOL_TIMEOUT", "3.0")))
    reconnect_timeout = max(1.0, float(os.environ.get("PG_RECONNECT_TIMEOUT", "10.0")))
    keepalives = max(0, int(os.environ.get("PG_KEEPALIVES", "1")))
    keepalives_idle = max(1, int(os.environ.get("PG_KEEPALIVES_IDLE", "5")))
    keepalives_interval = max(1, int(os.environ.get("PG_KEEPALIVES_INTERVAL", "2")))
    keepalives_count = max(1, int(os.environ.get("PG_KEEPALIVES_COUNT", "2")))
    statement_timeout_ms = max(500, int(os.environ.get("PG_STATEMENT_TIMEOUT_MS", "5000")))

    cfg_key = f"{dsn}|{min_sz}|{max_sz}|{connect_timeout}|{pool_timeout}|{reconnect_timeout}|{keepalives_idle}"
    if _PG_POOL is not None and _PG_POOL_DSN == cfg_key:
        return _PG_POOL
    if _PG_POOL is not None and _PG_POOL_DSN != cfg_key:
        try:
            _PG_POOL.close()
        except Exception:
            pass
        _PG_POOL = None
        _PG_POOL_DSN = ""
    try:
        from psycopg_pool import ConnectionPool  # type: ignore

        pool_kwargs = {
            "connect_timeout": connect_timeout,
            "keepalives": keepalives,
            "keepalives_idle": keepalives_idle,
            "keepalives_interval": keepalives_interval,
            "keepalives_count": keepalives_count,
            "options": f"-c statement_timeout={statement_timeout_ms}",
        }
        _PG_POOL = ConnectionPool(
            conninfo=dsn,
            min_size=min_sz,
            max_size=max_sz,
            timeout=pool_timeout,
            reconnect_timeout=reconnect_timeout,
            kwargs=pool_kwargs,
            check=ConnectionPool.check_connection,
            open=True,
        )
        _PG_POOL_DSN = cfg_key
        return _PG_POOL
    except ImportError:
        logger.warning("DATABASE_URL is configured but psycopg_pool is not installed; using Supabase/SQLite adapter.")
        return None
    except Exception as exc:
        logger.error("Failed initializing PostgreSQL connection pool: %s", exc)
        return None


def database_exists_or_postgres(sqlite_path: str) -> bool:
    """Return True when PostgreSQL is configured or when the local SQLite file exists."""
    if get_postgres_pool() is not None:
        return True
    return bool(sqlite_path) and os.path.exists(sqlite_path)


def check_database_readiness(sqlite_path: str) -> bool:
    """Verify primary SQLite WAL or Postgres pool responds within bounded timeout."""
    pool = get_postgres_pool()
    if pool is not None:
        readiness_timeout = max(0.5, float(os.environ.get("PG_READINESS_TIMEOUT", "3.0")))
        with pool.connection(timeout=readiness_timeout) as conn:
            conn.execute("SELECT 1")
        return True
    conn = connect_sqlite(sqlite_path)
    try:
        conn.execute("SELECT 1")
        return True
    finally:
        conn.close()
