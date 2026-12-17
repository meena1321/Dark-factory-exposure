import json
import os
import sqlite3
from typing import Any


class DurableStore:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self.conn = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=FULL;")
        self.conn.execute("PRAGMA busy_timeout=5000;")
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS snapshot (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                data TEXT NOT NULL
            );
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS wal_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                op TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            """
        )

    def load_all(self) -> tuple[dict[str, Any] | None, list[tuple[str, dict[str, Any]]]]:
        cur = self.conn.cursor()
        row = cur.execute("SELECT data FROM snapshot WHERE id = 1").fetchone()
        snap = json.loads(row[0]) if row is not None else None
        events: list[tuple[str, dict[str, Any]]] = []
        for op, payload_str in cur.execute(
            "SELECT op, payload FROM wal_events ORDER BY seq ASC"
        ):
            events.append((op, json.loads(payload_str)))
        return snap, events

    def replace_snapshot(self, snapshot_dict: dict[str, Any]) -> None:
        encoded = json.dumps(snapshot_dict, separators=(",", ":"), ensure_ascii=False)
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE;")
        try:
            cur.execute("DELETE FROM wal_events;")
            cur.execute(
                "INSERT OR REPLACE INTO snapshot (id, data) VALUES (1, ?);",
                (encoded,),
            )
            cur.execute("COMMIT;")
        except Exception:
            cur.execute("ROLLBACK;")
            raise

    def append_event(self, op: str, payload: dict[str, Any]) -> int:
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE;")
        try:
            cur.execute(
                "INSERT INTO wal_events (op, payload) VALUES (?, ?);",
                (op, encoded),
            )
            seq = cur.lastrowid or 0
            cur.execute("COMMIT;")
            return seq
        except Exception:
            cur.execute("ROLLBACK;")
            raise

    def wal_count(self) -> int:
        row = self.conn.execute("SELECT COUNT(*) FROM wal_events").fetchone()
        return int(row[0]) if row else 0
