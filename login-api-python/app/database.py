import sqlite3
from datetime import datetime, timezone
from typing import Any

from .config import DATABASE_PATH


def get_connection() -> sqlite3.Connection:
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database() -> None:
    with get_connection() as connection:
        connection.execute(
            '''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            '''
        )


def create_user(username: str, password_hash: str) -> dict[str, Any]:
    created_at = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:
        cursor = connection.execute(
            '''
            INSERT INTO users (username, password_hash, created_at)
            VALUES (?, ?, ?)
            ''',
            (username, password_hash, created_at),
        )
        user_id = cursor.lastrowid

    return {
        "id": user_id,
        "username": username,
        "created_at": created_at,
    }


def get_user_by_username(username: str) -> dict[str, Any] | None:
    with get_connection() as connection:
        row = connection.execute(
            '''
            SELECT id, username, password_hash, created_at
            FROM users
            WHERE username = ?
            ''',
            (username,),
        ).fetchone()

    return dict(row) if row else None
