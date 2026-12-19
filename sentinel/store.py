"""SQLite persistence: events, per-IP state (cooldown), enrichment cache, sent emails."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any, Iterable, Optional

from .parser import HoneypotEvent

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            REAL NOT NULL,
    ip            TEXT NOT NULL,
    source_port   TEXT, protocol TEXT, status TEXT, msg TEXT, description TEXT,
    user          TEXT, password TEXT, command TEXT, command_output TEXT,
    http_method   TEXT, request_uri TEXT, user_agent TEXT, host_header TEXT,
    body          TEXT, client TEXT, event_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ip_ts ON events(ip, ts);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);

CREATE TABLE IF NOT EXISTS ips (
    ip                     TEXT PRIMARY KEY,
    first_seen             REAL NOT NULL,
    last_seen              REAL NOT NULL,
    total_events           INTEGER NOT NULL DEFAULT 0,
    last_alert_at          REAL,
    alerts_sent            INTEGER NOT NULL DEFAULT 0,
    suppressed_since_alert INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS enrichment (
    ip         TEXT PRIMARY KEY,
    data       TEXT NOT NULL,
    fetched_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS emails (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL NOT NULL,
    kind      TEXT NOT NULL,        -- alert | digest | test
    ips       TEXT NOT NULL,        -- comma separated
    subject   TEXT,
    resend_id TEXT,
    status    TEXT NOT NULL,        -- sent | dry-run | failed
    error     TEXT
);
CREATE INDEX IF NOT EXISTS idx_emails_ts ON emails(ts);
"""

EVENT_COLS = (
    "ts", "ip", "source_port", "protocol", "status", "msg", "description", "user",
    "password", "command", "command_output", "http_method", "request_uri",
    "user_agent", "host_header", "body", "client", "event_id",
)


class Store:
    def __init__(self, path: str):
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        try:  # v1.1: remember what the alert pipeline decided for each event
            self.db.execute("ALTER TABLE events ADD COLUMN decision TEXT")
        except sqlite3.OperationalError:
            pass

    # ------------------------------------------------------------------ events
    def add_event(self, ev: HoneypotEvent) -> int:
        ts = ev.ts.timestamp()
        vals = (
            ts, ev.source_ip, ev.source_port, ev.protocol, ev.status, ev.msg,
            ev.description, ev.user, ev.password, ev.command, ev.command_output[:4000],
            ev.http_method, ev.request_uri, ev.user_agent, ev.host_header,
            ev.body[:4000], ev.client, ev.event_id,
        )
        with self._lock:
            cur = self.db.execute(
                f"INSERT INTO events ({','.join(EVENT_COLS)}) VALUES ({','.join('?' * len(EVENT_COLS))})",
                vals,
            )
            self.db.execute(
                """INSERT INTO ips (ip, first_seen, last_seen, total_events) VALUES (?, ?, ?, 1)
                   ON CONFLICT(ip) DO UPDATE SET
                     last_seen = MAX(last_seen, excluded.last_seen),
                     total_events = total_events + 1""",
                (ev.source_ip, ts, ts),
            )
            return int(cur.lastrowid)

    def set_decision(self, row_id: int, decision: str) -> None:
        with self._lock:
            self.db.execute("UPDATE events SET decision=? WHERE id=?", (decision, row_id))

    def events_for_ip(self, ip: str, since: float, limit: int = 500) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM events WHERE ip=? AND ts>=? ORDER BY ts ASC LIMIT ?",
                (ip, since, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def recent_events(self, limit: int = 200) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    # --------------------------------------------------------------------- ips
    def ip_state(self, ip: str) -> Optional[dict]:
        with self._lock:
            row = self.db.execute("SELECT * FROM ips WHERE ip=?", (ip,)).fetchone()
        return dict(row) if row else None

    def mark_alerted(self, ip: str, when: float) -> None:
        with self._lock:
            self.db.execute(
                """UPDATE ips SET last_alert_at=?, alerts_sent=alerts_sent+1,
                   suppressed_since_alert=0 WHERE ip=?""",
                (when, ip),
            )

    def bump_suppressed(self, ip: str) -> None:
        with self._lock:
            self.db.execute(
                "UPDATE ips SET suppressed_since_alert=suppressed_since_alert+1 WHERE ip=?", (ip,)
            )

    def top_ips(self, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                """SELECT i.*, e.data AS enrichment FROM ips i
                   LEFT JOIN enrichment e ON e.ip = i.ip
                   ORDER BY i.last_seen DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["enrichment"] = json.loads(d["enrichment"]) if d.get("enrichment") else None
            out.append(d)
        return out

    # -------------------------------------------------------------- enrichment
    def get_enrichment(self, ip: str, max_age: float) -> Optional[dict]:
        with self._lock:
            row = self.db.execute(
                "SELECT data, fetched_at FROM enrichment WHERE ip=?", (ip,)
            ).fetchone()
        if row and time.time() - row["fetched_at"] < max_age:
            return json.loads(row["data"])
        return None

    def put_enrichment(self, ip: str, data: dict) -> None:
        with self._lock:
            self.db.execute(
                """INSERT INTO enrichment (ip, data, fetched_at) VALUES (?, ?, ?)
                   ON CONFLICT(ip) DO UPDATE SET data=excluded.data, fetched_at=excluded.fetched_at""",
                (ip, json.dumps(data), time.time()),
            )

    # ------------------------------------------------------------------ emails
    def log_email(self, kind: str, ips: Iterable[str], subject: str, status: str,
                  resend_id: str = "", error: str = "") -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO emails (ts, kind, ips, subject, resend_id, status, error) VALUES (?,?,?,?,?,?,?)",
                (time.time(), kind, ",".join(ips), subject, resend_id, status, error),
            )

    def emails_since(self, since: float) -> int:
        with self._lock:
            row = self.db.execute(
                "SELECT COUNT(*) AS n FROM emails WHERE ts>=? AND status IN ('sent','dry-run')",
                (since,),
            ).fetchone()
        return int(row["n"])

    # ------------------------------------------------------------------- stats
    def stats(self, day_start: float) -> dict[str, Any]:
        with self._lock:
            q = self.db.execute
            return {
                "events_today": q("SELECT COUNT(*) FROM events WHERE ts>=?", (day_start,)).fetchone()[0],
                "ips_today": q("SELECT COUNT(DISTINCT ip) FROM events WHERE ts>=?", (day_start,)).fetchone()[0],
                "emails_today": q(
                    "SELECT COUNT(*) FROM emails WHERE ts>=? AND status IN ('sent','dry-run')", (day_start,)
                ).fetchone()[0],
                "total_events": q("SELECT COUNT(*) FROM events").fetchone()[0],
                "total_ips": q("SELECT COUNT(*) FROM ips").fetchone()[0],
                "protocols": {
                    r[0] or "?": r[1]
                    for r in q(
                        "SELECT protocol, COUNT(*) FROM events WHERE ts>=? GROUP BY protocol", (day_start,)
                    ).fetchall()
                },
            }

    def prune(self, older_than: float) -> int:
        with self._lock:
            cur = self.db.execute("DELETE FROM events WHERE ts<?", (older_than,))
            return cur.rowcount
