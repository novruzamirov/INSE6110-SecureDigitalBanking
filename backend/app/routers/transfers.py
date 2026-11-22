"""Money transfers: signed payment request -> bank checks -> signed receipt + signed notification."""

import binascii
import sqlite3
import time
import uuid

from cryptography import x509
from fastapi import APIRouter, Depends, HTTPException

from .. import config
from ..bank import bank_sign, get_user_account, read_balance, write_balance
from ..crypto import b64d, canonical_json, sha256_hex, verify
from ..database import get_db, transaction
from ..pki import keystore, verify_certificate
from ..schemas import TransferRequest
from ..secure_channel import EncryptedResponse, SecureContext, authenticated

router = APIRouter(prefix="/api", tags=["transfers"])


@router.post("/transfers", response_model=EncryptedResponse)
def create_transfer(ctx: SecureContext = Depends(authenticated), conn: sqlite3.Connection = Depends(get_db)):
    """Bank checks, in order:
    1. the customer's certificate was issued by the CA and is valid,
    2. the ECDSA signature over the payment is valid (authenticity, integrity, non-repudiation),
    3. the sender account belongs to the logged-in customer,
    4. the timestamp is fresh and the payment ID / random value were never seen (replay protection),
    5. the recipient is one of the customer's saved recipients,
    6. the sender has sufficient funds.
    Then both balances are updated and the transfer is logged in one atomic transaction.
    """
    body: TransferRequest = ctx.parse(TransferRequest)
    payment = body.payment.model_dump()
    signed_bytes = canonical_json(payment)
    user = get_user_account(conn, ctx.session.user_id)

    # 1 + 2. Certificate and signature
    cert = x509.load_pem_x509_certificate(user["certificate_pem"].encode("ascii"))
    if not verify_certificate(cert):
        raise HTTPException(status_code=403, detail="Customer certificate is not valid")
    try:
        signature = b64d(body.signature)
    except (ValueError, binascii.Error):
        signature = b""
    if not verify(cert.public_key(), signature, signed_bytes):
        raise HTTPException(status_code=401, detail="Invalid payment signature")

    # 3. Ownership
    if payment["sender_account"] != user["account_number"]:
        raise HTTPException(status_code=403, detail="Sender account does not belong to you")

    # 4a. Freshness
    now = int(time.time())
    if abs(now - payment["timestamp"]) > config.PAYMENT_MAX_AGE_SECONDS:
        raise HTTPException(status_code=400, detail="Payment request expired or timestamp invalid")
    try:
        if len(b64d(payment["nonce"])) < 16:
            raise ValueError
    except (ValueError, binascii.Error):
        raise HTTPException(status_code=422, detail="Nonce must be base64 of at least 16 random bytes") from None

    # 5. Known recipient
    if not conn.execute("SELECT 1 FROM recipients WHERE user_id = ? AND account_number = ?",
                        (user["id"], payment["recipient_account"])).fetchone():
        raise HTTPException(status_code=403, detail="Recipient is not in your saved recipients")

    storage = keystore().storage
    sender, recipient, amount = payment["sender_account"], payment["recipient_account"], payment["amount_cents"]

    with transaction(conn):
        # 4b. Replay check against stored records (UNIQUE constraints are a second line of defence)
        if conn.execute("SELECT 1 FROM transactions WHERE payment_id = ? OR nonce = ?",
                        (payment["payment_id"], payment["nonce"])).fetchone():
            raise HTTPException(status_code=409, detail="Duplicate payment rejected (replay detected)")

        # 6. Funds
        sender_balance = read_balance(conn, sender)
        if sender_balance < amount:
            raise HTTPException(status_code=400, detail="Insufficient funds")
        recipient_balance = read_balance(conn, recipient) + amount
        sender_balance -= amount
        write_balance(conn, sender, sender_balance)
        write_balance(conn, recipient, recipient_balance)

        # Signed receipt for the sender. request_hash ties it to the exact request that was signed.
        receipt = {
            "receipt_id": str(uuid.uuid4()),
            "payment_id": payment["payment_id"],
            "sender_account": sender,
            "recipient_account": recipient,
            "amount_cents": amount,
            "currency": payment["currency"],
            "status": "COMPLETED",
            "request_hash": sha256_hex(signed_bytes),
            "processed_at": now,
        }
        receipt_signature = bank_sign(receipt)
        conn.execute(
            "INSERT INTO transactions (payment_id, nonce, sender_account, recipient_account, request_hash, "
            "client_signature, details_enc, receipt_signature, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (payment["payment_id"], payment["nonce"], sender, recipient, receipt["request_hash"], body.signature,
             storage.encrypt(canonical_json({"payment": payment, "receipt": receipt}).decode(),
                             f"transactions.details:{payment['payment_id']}"),
             receipt_signature, now),
        )

        # Signed balance notification for the recipient
        notification = {
            "notification_id": str(uuid.uuid4()),
            "type": "CREDIT",
            "payment_id": payment["payment_id"],
            "account_number": recipient,
            "from_account": sender,
            "amount_cents": amount,
            "currency": payment["currency"],
            "new_balance_cents": recipient_balance,
            "created_at": now,
        }
        conn.execute(
            "INSERT INTO notifications (notification_id, account_number, body_enc, signature, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (notification["notification_id"], recipient,
             storage.encrypt(canonical_json(notification).decode(),
                             f"notifications.body:{notification['notification_id']}"),
             bank_sign(notification), now),
        )

    return ctx.reply({"receipt": receipt, "signature": receipt_signature, "balance_cents": sender_balance})
