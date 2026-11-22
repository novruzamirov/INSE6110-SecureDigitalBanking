"""SQLite storage. Sensitive columns (suffix `_enc`) are AES-GCM encrypted at rest."""

import sqlite3
from contextlib import contextmanager

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY,
    username        TEXT    NOT NULL UNIQUE,
    password_hash   TEXT    NOT NULL,
    full_name_enc   TEXT    NOT NULL,
    certificate_pem TEXT    NOT NULL,
    failed_logins   INTEGER NOT NULL DEFAULT 0,
    locked_until    INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    account_number TEXT    PRIMARY KEY,
    user_id        INTEGER NOT NULL UNIQUE REFERENCES users(id),
    balance_enc    TEXT    NOT NULL
);

-- "Known recipients": a customer can only send money to accounts saved here.
CREATE TABLE IF NOT EXISTS recipients (
    id             INTEGER PRIMARY KEY,
    user_id        INTEGER NOT NULL REFERENCES users(id),
    account_number TEXT    NOT NULL REFERENCES accounts(account_number),
    nickname_enc   TEXT    NOT NULL,
    UNIQUE (user_id, account_number)
);

-- Transfer log. payment_id and nonce are UNIQUE: a replayed request can never be stored twice.
CREATE TABLE IF NOT EXISTS transactions (
    id                INTEGER PRIMARY KEY,
    payment_id        TEXT    NOT NULL UNIQUE,
    nonce             TEXT    NOT NULL UNIQUE,
    sender_account    TEXT    NOT NULL,
    recipient_account TEXT    NOT NULL,
    request_hash      TEXT    NOT NULL,
    client_signature  TEXT    NOT NULL,
    details_enc       TEXT    NOT NULL,
    receipt_signature TEXT    NOT NULL,
    created_at        INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id              INTEGER PRIMARY KEY,
    notification_id TEXT    NOT NULL UNIQUE,
    account_number  TEXT    NOT NULL,
    body_enc       TEXT    NOT NULL,
    signature      TEXT    NOT NULL,
    created_at     INTEGER NOT NULL
);
"""


def connect() -> sqlite3.Connection:
    # isolation_level=None: we control transactions explicitly with `transaction()`.
    conn = sqlite3.connect(config.DB_PATH, isolation_level=None, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    with connect() as conn:
        conn.executescript(SCHEMA)


def get_db():
    """FastAPI dependency: one connection per request."""
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def transaction(conn: sqlite3.Connection):
    """BEGIN IMMEDIATE takes the write lock up front, so balance checks and updates are atomic."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")
