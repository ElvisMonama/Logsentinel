"""SQLite history of scans and findings."""
import sqlite3
from datetime import datetime

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY, source TEXT NOT NULL, run_at TEXT NOT NULL, events INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id),
    severity TEXT, rule TEXT, ip TEXT, detail TEXT, first_seen TEXT);
CREATE INDEX IF NOT EXISTS findings_ip ON findings(ip);
"""


def connect(path):
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    return db


def save(db, source, event_count, findings):
    with db:
        scan_id = db.execute(
            "INSERT INTO scans (source, run_at, events) VALUES (?, ?, ?)",
            (source, datetime.now().isoformat(timespec="seconds"), event_count)).lastrowid
        db.executemany(
            "INSERT INTO findings (scan_id, severity, rule, ip, detail, first_seen) VALUES (?,?,?,?,?,?)",
            [(scan_id, f.severity, f.rule, f.ip, f.detail, f.first_seen) for f in findings])
    return scan_id


def top_offenders(db, limit=10):
    return db.execute(
        "SELECT ip, COUNT(*) AS total, COUNT(DISTINCT scan_id) AS scans FROM findings "
        "GROUP BY ip ORDER BY total DESC, ip LIMIT ?", (limit,)).fetchall()
