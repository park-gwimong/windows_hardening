"""SQLite storage for submissions."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS submissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    submission_id TEXT NOT NULL UNIQUE,
    device_id TEXT NOT NULL,
    received_at TEXT NOT NULL,
    submitted_at TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    person_name TEXT NOT NULL DEFAULT '',
    department TEXT NOT NULL DEFAULT '',
    windows_user TEXT NOT NULL DEFAULT '',
    os_caption TEXT NOT NULL DEFAULT '',
    os_version TEXT NOT NULL DEFAULT '',
    os_build INTEGER NOT NULL DEFAULT 0,
    manufacturer TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    client_version TEXT NOT NULL DEFAULT '',
    catalog_version TEXT NOT NULL DEFAULT '',
    score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    pass_count INTEGER NOT NULL,
    fail_count INTEGER NOT NULL,
    unknown_count INTEGER NOT NULL,
    employee_id TEXT NOT NULL DEFAULT '',
    inventory_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_submissions_device ON submissions (device_id, id);
CREATE TABLE IF NOT EXISTS results (
    submission_id INTEGER NOT NULL REFERENCES submissions (id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    status TEXT NOT NULL,
    value TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (submission_id, check_id)
);
"""

_SUBMISSION_FIELDS = (
    "submission_id", "device_id", "received_at", "submitted_at", "hostname", "person_name", "department",
    "windows_user", "os_caption", "os_version", "os_build", "manufacturer", "model", "client_version",
    "catalog_version", "score", "grade", "pass_count", "fail_count", "unknown_count", "employee_id", "inventory_json",
)

# Columns added after the first release; older databases are upgraded in place on start.
_ADDED_COLUMNS = (
    ("employee_id", "TEXT NOT NULL DEFAULT ''"),
    ("inventory_json", "TEXT NOT NULL DEFAULT '{}'"),
)

# The most recent submission of each PC is that PC's current state.
_LATEST = "SELECT MAX(id) FROM submissions GROUP BY device_id"


class Database:
    def __init__(self, path: Path):
        self.path = str(path)
        with closing(self._connect()) as connection, connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(SCHEMA)
            existing = {row["name"] for row in connection.execute("PRAGMA table_info(submissions)")}
            for name, definition in _ADDED_COLUMNS:
                if name not in existing:
                    connection.execute(f"ALTER TABLE submissions ADD COLUMN {name} {definition}")

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def add_submission(self, record: dict, results: list[dict]) -> bool:
        """Store one submission. Returns False when this submissionId was already stored."""
        columns = ", ".join(_SUBMISSION_FIELDS)
        marks = ", ".join("?" for _ in _SUBMISSION_FIELDS)
        with closing(self._connect()) as connection, connection:
            try:
                cursor = connection.execute(
                    f"INSERT INTO submissions ({columns}) VALUES ({marks})",
                    [record[field] for field in _SUBMISSION_FIELDS],
                )
            except sqlite3.IntegrityError:
                return False
            connection.executemany(
                "INSERT INTO results (submission_id, check_id, status, value) VALUES (?, ?, ?, ?)",
                [(cursor.lastrowid, item["id"], item["status"], item["value"]) for item in results],
            )
        return True

    def _rows(self, sql: str, parameters=()) -> list[sqlite3.Row]:
        with closing(self._connect()) as connection:
            return connection.execute(sql, parameters).fetchall()

    def latest_submissions(self) -> list[sqlite3.Row]:
        return self._rows(
            f"SELECT * FROM submissions WHERE id IN ({_LATEST}) "
            "ORDER BY department COLLATE NOCASE, person_name COLLATE NOCASE, hostname COLLATE NOCASE"
        )

    def latest_results(self) -> list[sqlite3.Row]:
        """Every result row of every PC's most recent submission."""
        return self._rows(
            "SELECT r.submission_id, r.check_id, r.status, r.value, s.device_id FROM results r "
            f"JOIN submissions s ON s.id = r.submission_id WHERE s.id IN ({_LATEST})"
        )

    def device_history(self, device_id: str) -> list[sqlite3.Row]:
        return self._rows("SELECT * FROM submissions WHERE device_id = ? ORDER BY id DESC", (device_id,))

    def submission_results(self, submission_row_id: int) -> list[sqlite3.Row]:
        return self._rows("SELECT check_id, status, value FROM results WHERE submission_id = ?", (submission_row_id,))

    def delete_device(self, device_id: str) -> int:
        with closing(self._connect()) as connection, connection:
            return connection.execute("DELETE FROM submissions WHERE device_id = ?", (device_id,)).rowcount
