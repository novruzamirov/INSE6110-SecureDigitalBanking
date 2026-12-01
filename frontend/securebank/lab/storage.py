"""Looks at the bank's files the way a thief who copied the disk would. Read-only."""

import contextlib
import sqlite3
from pathlib import Path

TABLES = {
    "users": ["username", "password_hash", "full_name_enc", "failed_logins", "locked_until"],
    "accounts": ["account_number", "user_id", "balance_enc"],
    "recipients": ["user_id", "account_number", "nickname_enc"],
    "transactions": ["payment_id", "sender_account", "recipient_account", "request_hash", "details_enc"],
    "notifications": ["notification_id", "account_number", "body_enc"],
}


def protection(column: str) -> str:
    if column.endswith("_enc"):
        return "encrypted"
    if column in ("password_hash", "request_hash"):
        return "hashed"
    return "plain"


def read_tables(data_dir: Path, limit: int = 4, hide_lab: bool = True) -> dict:
    """The newest rows of each table, exactly as stored."""
    path = data_dir / "bank.db"
    if not path.exists():
        return {}
    result = {}
    with contextlib.closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=5)) as conn:
        conn.row_factory = sqlite3.Row
        lab_ids = [r["id"] for r in conn.execute("SELECT id FROM users WHERE username LIKE 'lab\\_%' ESCAPE '\\'")]
        lab_accounts = [r["account_number"] for r in conn.execute("SELECT account_number, user_id FROM accounts")
                        if r["account_number"] and r["user_id"] in set(lab_ids)]
        hidden = set(lab_ids), set(lab_accounts)
        for table, columns in TABLES.items():
            rows = []
            for row in conn.execute(f"SELECT * FROM {table} ORDER BY rowid DESC"):
                keys = row.keys()
                if hide_lab and (
                        (table == "users" and row["id"] in hidden[0])
                        or ("user_id" in keys and row["user_id"] in hidden[0])
                        or ("account_number" in keys and row["account_number"] in hidden[1])
                        or ("sender_account" in keys and row["sender_account"] in hidden[1])):
                    continue
                rows.append([str(row[c]) for c in columns])
                if len(rows) == limit:
                    break
            total = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            result[table] = {"columns": [(c, protection(c)) for c in columns], "rows": rows, "total": total}
    return result


def search(data_dir: Path, values: list[tuple[str, str]]) -> list[dict]:
    """How often does each known value appear in the raw bytes of the database file?

    Values shorter than 5 characters are skipped: they would appear by chance in random-looking data.
    """
    path = data_dir / "bank.db"
    content = path.read_bytes() if path.exists() else b""
    return [{"label": label, "value": value, "count": content.count(value.encode("utf-8"))}
            for label, value in values if len(value) >= 5]


def key_files(folder: Path) -> list[tuple[str, str]]:
    """Only the first line of each file: enough to show that private keys are encrypted."""
    result = []
    for path in sorted(folder.glob("*")) if folder.exists() else []:
        if path.suffix == ".pem":
            with path.open() as file:
                result.append((path.name, file.readline().strip()))
        elif path.is_file():
            result.append((path.name, f"{path.stat().st_size} random bytes (salt)"))
    return result
