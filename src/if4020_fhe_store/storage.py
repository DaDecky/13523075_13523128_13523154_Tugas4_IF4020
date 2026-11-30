from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


class Store:
    def __init__(self, path: str | Path = "store.sqlite3") -> None:
        self.path = str(path)
        with self.connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS accounts (user_id TEXT PRIMARY KEY, artifacts TEXT NOT NULL, balance TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS transactions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, metadata TEXT NOT NULL, balance TEXT NOT NULL, UNIQUE(user_id, id));
            """)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        finally:
            db.close()

    def create_account(self, user_id: str, artifacts: dict, balance: str) -> None:
        with self.connect() as db:
            db.execute("INSERT INTO accounts(user_id, artifacts, balance) VALUES (?, ?, ?)", (user_id, json.dumps(artifacts), balance))

    def account(self, user_id: str) -> sqlite3.Row | None:
        with self.connect() as db:
            return db.execute("SELECT * FROM accounts WHERE user_id=?", (user_id,)).fetchone()

    def update_transaction(self, user_id: str, balance: str, metadata: dict) -> int:
        with self.connect() as db:
            db.execute("UPDATE accounts SET balance=? WHERE user_id=?", (balance, user_id))
            cur = db.execute("INSERT INTO transactions(user_id, metadata, balance) VALUES (?, ?, ?)", (user_id, json.dumps(metadata), balance))
            return int(cur.lastrowid)

    def history(self, user_id: str) -> list[dict]:
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT id, metadata, balance FROM transactions WHERE user_id=? ORDER BY id", (user_id,))]

