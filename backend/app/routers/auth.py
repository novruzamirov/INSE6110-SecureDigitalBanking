"""Registration, login and logout (all inside the encrypted channel)."""

import secrets
import sqlite3
import time

from fastapi import APIRouter, Depends, HTTPException

from .. import config
from ..bank import write_balance
from ..crypto import hash_password, verify_password
from ..database import get_db, transaction
from ..pki import cert_to_pem, issue_customer_certificate, keystore, load_customer_public_key
from ..schemas import LoginRequest, RegisterRequest
from ..secure_channel import EncryptedResponse, SecureContext, authenticated, secure_channel, sessions

router = APIRouter(prefix="/api/auth", tags=["auth"])

# Used when the username does not exist, so the response time does not reveal valid usernames.
_DUMMY_HASH = hash_password(secrets.token_hex(16))


def _new_account_number(conn: sqlite3.Connection) -> str:
    while True:
        number = f"{secrets.randbelow(10**10):010d}"
        if not conn.execute("SELECT 1 FROM accounts WHERE account_number = ?", (number,)).fetchone():
            return number


@router.post("/register", response_model=EncryptedResponse)
def register(ctx: SecureContext = Depends(secure_channel), conn: sqlite3.Connection = Depends(get_db)):
    """Create a customer. The customer generates their signing key pair locally and sends only the public
    key; the CA certifies it and the certificate is returned. The private key never leaves the client."""
    body: RegisterRequest = ctx.parse(RegisterRequest)
    try:
        public_key = load_customer_public_key(body.public_key_pem)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid public key (EC P-256 PEM required)") from None

    cert = issue_customer_certificate(public_key, body.username)
    storage = keystore().storage
    with transaction(conn):
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (body.username,)).fetchone():
            raise HTTPException(status_code=409, detail="Username already taken")
        user_id = conn.execute(
            "INSERT INTO users (username, password_hash, full_name_enc, certificate_pem, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (body.username, hash_password(body.password),
             storage.encrypt(body.full_name, f"users.full_name:{body.username}"),
             cert_to_pem(cert), int(time.time())),
        ).lastrowid
        account_number = _new_account_number(conn)
        conn.execute("INSERT INTO accounts (account_number, user_id, balance_enc) VALUES (?, ?, '')",
                     (account_number, user_id))
        write_balance(conn, account_number, config.INITIAL_BALANCE_CENTS)

    return ctx.reply({
        "username": body.username,
        "account_number": account_number,
        "balance_cents": config.INITIAL_BALANCE_CENTS,
        "certificate_pem": cert_to_pem(cert),
    })


@router.post("/login", response_model=EncryptedResponse)
def login(ctx: SecureContext = Depends(secure_channel), conn: sqlite3.Connection = Depends(get_db)):
    """Password login bound to the current secure session. Accounts lock after repeated failures."""
    body: LoginRequest = ctx.parse(LoginRequest)
    now = int(time.time())
    user = conn.execute("SELECT * FROM users WHERE username = ?", (body.username,)).fetchone()

    if user and user["locked_until"] > now:
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again later.")

    if not verify_password(body.password, user["password_hash"] if user else _DUMMY_HASH) or not user:
        if user:
            failed = user["failed_logins"] + 1
            locked_until = now + config.LOCKOUT_SECONDS if failed >= config.MAX_FAILED_LOGINS else 0
            conn.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                         (0 if locked_until else failed, locked_until, user["id"]))
        raise HTTPException(status_code=401, detail="Invalid username or password")

    conn.execute("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (user["id"],))
    ctx.session.user_id = user["id"]
    account = conn.execute("SELECT account_number FROM accounts WHERE user_id = ?", (user["id"],)).fetchone()
    return ctx.reply({
        "username": user["username"],
        "account_number": account["account_number"],
        "certificate_pem": user["certificate_pem"],
    })


@router.post("/logout", response_model=EncryptedResponse)
def logout(ctx: SecureContext = Depends(authenticated)):
    """End the session and destroy its key."""
    response = ctx.reply({"message": "Logged out"})
    sessions.delete(ctx.session.id)
    return response
