"""Shared helpers for reading/writing encrypted account data and producing bank signatures."""

import sqlite3

from .crypto import b64e, canonical_json, sign
from .pki import keystore


def read_balance(conn: sqlite3.Connection, account_number: str) -> int:
    row = conn.execute("SELECT balance_enc FROM accounts WHERE account_number = ?", (account_number,)).fetchone()
    return int(keystore().storage.decrypt(row["balance_enc"], f"accounts.balance:{account_number}"))


def write_balance(conn: sqlite3.Connection, account_number: str, cents: int) -> None:
    enc = keystore().storage.encrypt(str(cents), f"accounts.balance:{account_number}")
    conn.execute("UPDATE accounts SET balance_enc = ? WHERE account_number = ?", (enc, account_number))


def get_user_account(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row:
    return conn.execute(
        "SELECT u.id, u.username, u.full_name_enc, u.certificate_pem, a.account_number "
        "FROM users u JOIN accounts a ON a.user_id = u.id WHERE u.id = ?", (user_id,)
    ).fetchone()


def full_name(row: sqlite3.Row) -> str:
    return keystore().storage.decrypt(row["full_name_enc"], f"users.full_name:{row['username']}")


def bank_sign(document: dict) -> str:
    """Bank's ECDSA signature over the canonical JSON of a document (receipts, notifications)."""
    return b64e(sign(keystore().bank_key, canonical_json(document)))
