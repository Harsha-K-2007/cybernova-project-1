"""Database layer for cybernova.

Public interface used by the rest of the team:

    run_query(sql, params=())      -> (columns, rows)
    get_schema()                   -> {table: [column, ...]}
    get_sample_rows(table, n=20)   -> [ {column: value, ...}, ... ]
    table_checksums()              -> {table: sha256}   (for the "stored data unchanged" metric)
    init_db(reset=True)            -> builds schema + synthetic data

Backend is chosen by environment variables:
    DB_BACKEND=sqlite (default) | postgres
    DB_PATH=bank.db             (sqlite file)
    PG_DSN="dbname=bank user=postgres password=... host=localhost"   (postgres)

Write a query with "?" placeholders on BOTH backends; they are converted for
PostgreSQL automatically. All queries run on a read-only connection, so this
layer can never change stored data.
"""
import hashlib
import os
import re
import sqlite3
import sys
from pathlib import Path

BASE = Path(__file__).parent
SCHEMA_FILE = BASE / "schema.sql"


def _backend() -> str:
    return os.getenv("DB_BACKEND", "sqlite").lower()


def _sqlite_path() -> str:
    return os.getenv("DB_PATH", str(BASE / "bank.db"))


# ---------------------------------------------------------------- connections
def _connect(write: bool = False):
    if _backend() == "postgres":
        import psycopg2  # imported lazily so SQLite users don't need it
        conn = psycopg2.connect(os.environ["PG_DSN"])
        if not write:
            conn.set_session(readonly=True, autocommit=True)
        return conn
    path = _sqlite_path()
    if write:
        return sqlite3.connect(path)
    if not Path(path).exists():
        raise FileNotFoundError(f"{path} not found. Run: python db.py init")
    return sqlite3.connect(f"file:{Path(path).resolve().as_posix()}?mode=ro", uri=True)


# ---------------------------------------------------------------- safety guard
_COMMENTS = re.compile(r"(--[^\n]*|/\*.*?\*/)", re.S)


def _check_read_only(sql: str) -> None:
    cleaned = _COMMENTS.sub(" ", sql).strip().rstrip(";").strip()
    if not cleaned:
        raise ValueError("Empty query.")
    if ";" in cleaned:
        raise ValueError("Only a single statement is allowed.")
    if cleaned.split(None, 1)[0].lower() not in ("select", "with"):
        raise ValueError("Only SELECT queries are allowed.")


def _adapt(sql: str, params):
    """Convert '?' placeholders for PostgreSQL."""
    if _backend() != "postgres":
        return sql, params
    if params:
        return sql.replace("%", "%%").replace("?", "%s"), params
    return sql, None


# ---------------------------------------------------------------- public API
def run_query(sql: str, params=()):
    """Run a read-only query. Returns (columns, rows)."""
    _check_read_only(sql)
    sql, params = _adapt(sql, tuple(params) if params else ())
    conn = _connect()
    try:
        cur = conn.cursor()
        cur.execute(sql, params) if params else cur.execute(sql)
        columns = [d[0] for d in cur.description]
        rows = cur.fetchall()
        return columns, rows
    finally:
        conn.close()


def get_schema() -> dict:
    """{table: [columns]} for every table in the database."""
    if _backend() == "postgres":
        cols, rows = run_query(
            "SELECT table_name, column_name FROM information_schema.columns "
            "WHERE table_schema = 'public' ORDER BY table_name, ordinal_position")
        schema = {}
        for t, c in rows:
            schema.setdefault(t, []).append(c)
        return schema
    _, tables = run_query(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
    schema = {}
    for (t,) in tables:
        _, info = run_query(f"SELECT name FROM pragma_table_info('{t}')")
        schema[t] = [r[0] for r in info]
    return schema


def get_sample_rows(table: str, n: int = 20) -> list:
    """Random sample of n rows as dicts (used by the Auto Tagger)."""
    if table not in get_schema():          # whitelist: blocks injection via table name
        raise ValueError(f"Unknown table: {table}")
    cols, rows = run_query(f"SELECT * FROM {table} ORDER BY RANDOM() LIMIT {int(n)}")
    return [dict(zip(cols, r)) for r in rows]


def table_checksums() -> dict:
    """SHA-256 per table over all rows. Compare before/after queries to prove data is unchanged."""
    out = {}
    for table in get_schema():
        h = hashlib.sha256()
        _, rows = run_query(f"SELECT * FROM {table} ORDER BY 1")
        for row in rows:
            h.update(repr(row).encode())
        out[table] = h.hexdigest()
    return out


# ---------------------------------------------------------------- setup
def init_db(reset: bool = True) -> None:
    """Create schema and load synthetic data (the only code path that writes)."""
    import seed
    if _backend() == "sqlite" and reset and Path(_sqlite_path()).exists():
        os.remove(_sqlite_path())
    conn = _connect(write=True)
    try:
        cur = conn.cursor()
        if _backend() == "postgres":
            from psycopg2.extras import execute_values
            cur.execute(SCHEMA_FILE.read_text())

            def insert(table, columns, rows):
                execute_values(cur, f"INSERT INTO {table} ({', '.join(columns)}) VALUES %s", rows,
                               page_size=5000)
        else:
            conn.executescript(SCHEMA_FILE.read_text())

            def insert(table, columns, rows):
                marks = ", ".join("?" * len(columns))
                cur.executemany(f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({marks})", rows)
        seed.seed(insert)
        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "help"
    if cmd == "init":
        init_db()
        print(f"[{_backend()}] database ready")
        for t, c in get_schema().items():
            print(f"  {t:<16} {run_query(f'SELECT COUNT(*) FROM {t}')[1][0][0]:>7} rows, {len(c)} columns")
    elif cmd == "demo":
        cols, rows = run_query(
            "SELECT c.name, k.card_no, c.aadhaar, a.balance FROM customers c "
            "JOIN accounts a ON a.customer_id = c.customer_id "
            "JOIN cards k ON k.account_id = a.account_id LIMIT 1")
        print(cols, rows)
    else:
        print("usage: python db.py init | demo")
