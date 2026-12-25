"""Inter-procedural Python taint test fixture (true positives + sanitizer true negatives)."""

import sqlite3
import subprocess
from flask import request


def _exec_sql(conn, query_text):
    return conn.execute(query_text).fetchall()


def _exec_safe_sql(conn, uid):
    return conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchall()


def search_users():
    # Vulnerable: cross-function taint flow into SQL execute()
    term = request.args.get("q")
    sql = f"SELECT * FROM users WHERE name = '{term}'"
    return _exec_sql(sqlite3.connect(":memory:"), sql)


def safe_user():
    # Safe: sanitized with int() and parameterized query
    uid = int(request.args.get("id", "0"))
    return _exec_safe_sql(sqlite3.connect(":memory:"), uid)


def run_ping():
    host = request.args.get("host")
    return subprocess.run(f"ping -c 1 {host}", shell=True)
