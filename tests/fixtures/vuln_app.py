"""Intentionally vulnerable Python fixture for OWASP Top 10 offline testing."""

import os
import pickle
import sqlite3
import subprocess
import requests

API_KEY = "sk-live-secret-demo-token-1234567890"
DEBUG = True


def get_user(user_id):
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    return cur.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchall()


def run_diag(host):
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)


def load_blob(raw_bytes):
    return pickle.loads(raw_bytes)


def fetch_url(target_url):
    return requests.get(target_url, verify=False, timeout=5)
