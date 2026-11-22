"""Account summary, transaction history, saved recipients and notifications.

These endpoints use POST because every request carries an encrypted envelope in its body.
"""

import json
import sqlite3

from fastapi import APIRouter, Depends, HTTPException

from ..bank import full_name, get_user_account, read_balance
from ..database import get_db
from ..pki import keystore
from ..schemas import AddRecipientRequest, RemoveRecipientRequest
from ..secure_channel import EncryptedResponse, SecureContext, authenticated

router = APIRouter(prefix="/api", tags=["account"])


def _nickname_ctx(user_id: int, account_number: str) -> str:
    return f"recipients.nickname:{user_id}:{account_number}"


@router.post("/account/summary", response_model=EncryptedResponse)
def account_summary(ctx: SecureContext = Depends(authenticated), conn: sqlite3.Connection = Depends(get_db)):
    user = get_user_account(conn, ctx.session.user_id)
    return ctx.reply({
        "username": user["username"],
        "full_name": full_name(user),
        "account_number": user["account_number"],
        "balance_cents": read_balance(conn, user["account_number"]),
    })


@router.post("/account/transactions", response_model=EncryptedResponse)
def transaction_history(ctx: SecureContext = Depends(authenticated), conn: sqlite3.Connection = Depends(get_db)):
    """Sent and received transfers, each as the bank-signed receipt (verifiable with the bank certificate)."""
    account = get_user_account(conn, ctx.session.user_id)["account_number"]
    rows = conn.execute(
        "SELECT * FROM transactions WHERE sender_account = ? OR recipient_account = ? ORDER BY id DESC",
        (account, account),
    ).fetchall()
    storage = keystore().storage
    items = []
    for row in rows:
        details = json.loads(storage.decrypt(row["details_enc"], f"transactions.details:{row['payment_id']}"))
        items.append({
            "direction": "sent" if row["sender_account"] == account else "received",
            "receipt": details["receipt"],
            "signature": row["receipt_signature"],
        })
    return ctx.reply({"transactions": items})


@router.post("/recipients/list", response_model=EncryptedResponse)
def list_recipients(ctx: SecureContext = Depends(authenticated), conn: sqlite3.Connection = Depends(get_db)):
    rows = conn.execute("SELECT id, account_number, nickname_enc FROM recipients WHERE user_id = ? ORDER BY id",
                        (ctx.session.user_id,)).fetchall()
    storage = keystore().storage
    return ctx.reply({"recipients": [
        {"id": r["id"], "account_number": r["account_number"],
         "nickname": storage.decrypt(r["nickname_enc"], _nickname_ctx(ctx.session.user_id, r["account_number"]))}
        for r in rows
    ]})


@router.post("/recipients/add", response_model=EncryptedResponse)
def add_recipient(ctx: SecureContext = Depends(authenticated), conn: sqlite3.Connection = Depends(get_db)):
    body: AddRecipientRequest = ctx.parse(AddRecipientRequest)
    own = get_user_account(conn, ctx.session.user_id)["account_number"]
    if body.account_number == own:
        raise HTTPException(status_code=400, detail="Cannot add your own account as a recipient")
    if not conn.execute("SELECT 1 FROM accounts WHERE account_number = ?", (body.account_number,)).fetchone():
        raise HTTPException(status_code=404, detail="Account not found")
    if conn.execute("SELECT 1 FROM recipients WHERE user_id = ? AND account_number = ?",
                    (ctx.session.user_id, body.account_number)).fetchone():
        raise HTTPException(status_code=409, detail="Recipient already saved")

    nickname_enc = keystore().storage.encrypt(body.nickname, _nickname_ctx(ctx.session.user_id, body.account_number))
    rid = conn.execute("INSERT INTO recipients (user_id, account_number, nickname_enc) VALUES (?, ?, ?)",
                       (ctx.session.user_id, body.account_number, nickname_enc)).lastrowid
    return ctx.reply({"id": rid, "account_number": body.account_number, "nickname": body.nickname})


@router.post("/recipients/remove", response_model=EncryptedResponse)
def remove_recipient(ctx: SecureContext = Depends(authenticated), conn: sqlite3.Connection = Depends(get_db)):
    body: RemoveRecipientRequest = ctx.parse(RemoveRecipientRequest)
    deleted = conn.execute("DELETE FROM recipients WHERE id = ? AND user_id = ?",
                           (body.recipient_id, ctx.session.user_id)).rowcount
    if not deleted:
        raise HTTPException(status_code=404, detail="Recipient not found")
    return ctx.reply({"message": "Recipient removed"})


@router.post("/notifications", response_model=EncryptedResponse)
def notifications(ctx: SecureContext = Depends(authenticated), conn: sqlite3.Connection = Depends(get_db)):
    """Bank-signed balance notifications (e.g. incoming credits)."""
    account = get_user_account(conn, ctx.session.user_id)["account_number"]
    rows = conn.execute("SELECT * FROM notifications WHERE account_number = ? ORDER BY id DESC",
                        (account,)).fetchall()
    storage = keystore().storage
    return ctx.reply({"notifications": [
        {"notification": json.loads(storage.decrypt(r["body_enc"], f"notifications.body:{r['notification_id']}")),
         "signature": r["signature"]}
        for r in rows
    ]})
