"""Run store: SQLite, because a demo that keeps results in a JSON blob cannot
answer "which class is most common this week" without loading everything.

Two tables: one row per run, one row per call, with the full record kept
alongside the columns the UI filters on.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id      TEXT PRIMARY KEY,
    label       TEXT,
    started_at  REAL,
    finished_at REAL,
    call_count  INTEGER,
    meta        TEXT
);
CREATE TABLE IF NOT EXISTS calls (
    call_id         TEXT PRIMARY KEY,
    run_id          TEXT NOT NULL,
    seq             INTEGER,
    kind            TEXT,
    target          TEXT,
    profile         TEXT,
    class           TEXT,
    owner           TEXT,
    passed          INTEGER,
    score           REAL,
    wall_ms         INTEGER,
    contained       INTEGER,
    expect          TEXT,
    record          TEXT
);
CREATE INDEX IF NOT EXISTS calls_by_run ON calls(run_id, seq);
CREATE INDEX IF NOT EXISTS calls_by_class ON calls(class);
"""


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # -- writes ---------------------------------------------------------
    def save_run(self, run_id: str, label: str, started_at: float, finished_at: float,
                 call_count: int, meta: dict) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO runs(run_id,label,started_at,finished_at,call_count,meta) "
            "VALUES(?,?,?,?,?,?)",
            (run_id, label, started_at, finished_at, call_count, json.dumps(meta)),
        )
        self.conn.commit()

    def save_call(self, run_id: str, record: dict) -> None:
        verdict = record.get("classification") or {}
        self.conn.execute(
            "INSERT OR REPLACE INTO calls(call_id,run_id,seq,kind,target,profile,class,owner,"
            "passed,score,wall_ms,contained,expect,record) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                record["call_id"], run_id, record["seq"], record["kind"],
                record.get("tool") or record.get("probe"), record["profile"],
                verdict.get("class"), verdict.get("owner"),
                1 if (record.get("score") or {}).get("passed") else 0,
                (record.get("score") or {}).get("score"),
                record.get("wall_ms"),
                None if verdict.get("contained") is None else (1 if verdict["contained"] else 0),
                record.get("expect"),
                json.dumps(record),
            ),
        )
        self.conn.commit()

    # -- reads ----------------------------------------------------------
    def runs(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT run_id,label,started_at,finished_at,call_count FROM runs ORDER BY started_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    def run_meta(self, run_id: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if not row:
            return None
        out = dict(row)
        out["meta"] = json.loads(out["meta"] or "{}")
        return out

    def calls(self, run_id: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT call_id,seq,kind,target,profile,class,owner,passed,score,wall_ms,contained,expect "
            "FROM calls WHERE run_id=? ORDER BY seq", (run_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def call(self, call_id: str) -> dict | None:
        row = self.conn.execute("SELECT record FROM calls WHERE call_id=?", (call_id,)).fetchone()
        return json.loads(row["record"]) if row else None

    def latest_run(self) -> str | None:
        row = self.conn.execute("SELECT run_id FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
        return row["run_id"] if row else None

    def close(self) -> None:
        self.conn.close()


def new_run_id(prefix: str = "run") -> str:
    return "%s-%s" % (prefix, time.strftime("%Y%m%d-%H%M%S"))
