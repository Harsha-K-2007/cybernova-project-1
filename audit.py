"""Audit log in its own SQLite file. Never stores result rows or literal values."""
import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from tagger import PATTERNS

DB_PATH = "audit.db"
ROLES = ("user", "manager", "admin", "support_agent", "auditor")


def scrub_sql(sql):
    """Remove comments, every literal value and anything that looks like PII."""
    token = re.compile(
        r"""(--[^\n]*|/\*.*?(?:\*/|$))|('(?:[^']|'')*'?|"(?:[^"]|"")*"?)""", re.S)
    sql = token.sub(lambda m: " " if m.group(1) else "'?'", sql)
    for rx in PATTERNS.values():
        sql = rx.sub("?", sql)
    return re.sub(r"(?<![\w.])\d+(?:\.\d+)?", "?", sql).strip()


def _connect(db_path):
    con = sqlite3.connect(db_path or DB_PATH, timeout=10)
    con.execute("""CREATE TABLE IF NOT EXISTS audit_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT NOT NULL,
        user TEXT NOT NULL, role TEXT NOT NULL, team TEXT, sql TEXT NOT NULL,
        masked_columns TEXT NOT NULL, status TEXT NOT NULL, reason TEXT)""")
    return con


def log_query(user, role, sql, masked_columns=(), status="allowed", reason=None,
              team=None, db_path=None):
    """Call after every query, including blocked or failed ones. Returns the row id."""
    if role not in ROLES:
        raise ValueError(f"Unknown role: {role}")
    if status not in ("allowed", "blocked", "error"):
        raise ValueError(f"Unknown status: {status}")
    cols = sorted(".".join(c) if isinstance(c, tuple) else str(c) for c in masked_columns)
    with closing(_connect(db_path)) as con, con:
        cur = con.execute(
            "INSERT INTO audit_log(time,user,role,team,sql,masked_columns,status,reason)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), user, role, team,
             scrub_sql(sql), json.dumps(cols), status,
             scrub_sql_reason(reason)))
        return cur.lastrowid


def scrub_sql_reason(text):
    """Error messages can echo values, so remove PII patterns from them too."""
    if text is None:
        return None
    for rx in PATTERNS.values():
        text = rx.sub("?", text)
    return re.sub(r"'[^']*'", "'?'", text)


def get_logs(viewer_role, viewer_team=None, user=None, date=None, limit=100, db_path=None):
    """admin sees all, manager sees own team, user sees nothing.
    viewer_role and viewer_team must come from the login session, not from a form."""
    where, args = [], []
    if viewer_role == "manager" and viewer_team:
        where.append("team = ?")
        args.append(viewer_team)
    elif viewer_role not in ("admin", "auditor"):
        raise PermissionError("Not allowed to view the audit log")
    if user:
        where.append("user = ?")
        args.append(user)
    if date:  # "YYYY-MM-DD" (UTC)
        where.append("substr(time,1,10) = ?")
        args.append(str(date))
    q = "SELECT * FROM audit_log"
    if where:
        q += " WHERE " + " AND ".join(where)
    q += " ORDER BY id DESC LIMIT ?"
    with closing(_connect(db_path)) as con:
        con.row_factory = sqlite3.Row
        rows = [dict(r) for r in con.execute(q, args + [limit])]
    for r in rows:
        r["masked_columns"] = json.loads(r["masked_columns"])
    return rows
