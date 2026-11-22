# Backend — Secure Digital Banking API

FastAPI REST API. All cryptography uses the `cryptography` library (no home-made crypto).

## Run

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate          # Windows  (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt

set BANK_KEY_PASSPHRASE=<long random passphrase>   # see .env.example
uvicorn app.main:app --reload
```

- Interactive docs: http://localhost:8000/docs
- Tests: `pytest`

On first start the bank creates `data/` (git-ignored) holding the SQLite database, the CA and bank
certificates, and their private keys (encrypted with `BANK_KEY_PASSPHRASE`).

## Layout

| File | Purpose |
|---|---|
| `app/crypto.py` | AES-GCM, ECDH + HKDF, ECDSA, SHA-256, scrypt, encrypted DB fields |
| `app/pki.py` | Simulated CA, bank certificate, customer certificates, storage key |
| `app/secure_channel.py` | Session store and the encrypted request/response envelope |
| `app/routers/` | `public` (certs, handshake), `auth`, `accounts`, `transfers` |
| `tests/secure_client.py` | Reference client: the customer side of the protocol (use it as a guide for the frontend) |
| `tests/test_api.py` | Happy path + attacks: tampering, replay, wrong keys, brute force, at-rest encryption |

## Cryptography

| Goal | Implementation |
|---|---|
| Authenticate the bank | Bank's P-256 key is certified by the CA (X.509). The client verifies the bank certificate against the CA certificate, then verifies the bank's signature on the handshake. |
| Session key | Ephemeral ECDH P-256 → HKDF-SHA256 → 256-bit AES key (forward secrecy). Keys are kept only in memory. |
| Confidentiality + integrity in transit | Every protected request/response is AES-256-GCM encrypted. Associated data binds it to the session and endpoint. |
| Authenticity, non-repudiation | Customer signs each payment with their own ECDSA P-256 key (generated client-side, certified by the CA at registration). The bank signs receipts and notifications. |
| Integrity checks | SHA-256 hash of the signed request is included in the bank's receipt; certificate fingerprints. |
| Encryption at rest | Balances, names, recipient nicknames, transaction details and notifications are AES-256-GCM encrypted. The row identity is used as associated data, so ciphertexts can't be moved between rows. The key is derived from the passphrase with scrypt. |
| Replay protection | Channel: strictly increasing `seq` per session. Payment: unique `payment_id` + random `nonce` checked against the database, and a timestamp within ±5 minutes. |
| Brute force | Passwords hashed with salted scrypt; accounts lock for 15 minutes after 5 failed logins. |

Formats (all binary values are **standard base64**):
- Public keys in the handshake: uncompressed P-256 point, 65 bytes (WebCrypto `exportKey("raw")`).
- Customer public key at registration: SPKI PEM (WebCrypto `exportKey("spki")` wrapped in PEM).
- Signatures: ECDSA P-256 / SHA-256, raw `r||s`, 64 bytes (what WebCrypto produces).
- Signed documents: canonical JSON, i.e. keys sorted, no whitespace (`{"a":1,"b":"x"}`).

## Protocol

### 1. Trust and secure channel (plain JSON)

| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | Health check |
| GET | `/api/pki/ca-certificate` | CA root certificate (the client's trust anchor) |
| GET | `/api/pki/bank-certificate` | Bank certificate, signed by the CA |
| POST | `/api/session/handshake` | `{client_public_key}` → `{session_id, server_public_key, signature, expires_at}` |

Client steps:
1. Verify the bank certificate was issued by the CA.
2. Generate an ephemeral P-256 key pair and call the handshake.
3. Verify `signature` with the bank certificate's key over
   `"SDB-HANDSHAKE-V1" || client_public_key(65 bytes) || server_public_key(65 bytes) || session_id(ASCII)`.
4. `session_key = HKDF-SHA256(ECDH(client_priv, server_pub), salt = session_id (ASCII), info = "SDB session key v1", 32 bytes)`.

### 2. Encrypted envelope

Every endpoint below is `POST`, and its body is:

```json
{ "session_id": "...", "nonce": "<12 random bytes>", "ciphertext": "<AES-GCM ciphertext+tag>" }
```

- Plaintext: `{"seq": <int, +1 per request>, "data": { ...endpoint fields... }}`
- Request AAD: `request|<session_id>|<path>`, e.g. `request|abc123|/api/transfers`
- Successful (200) responses are `{"nonce", "ciphertext"}` with AAD `response|<session_id>|<path>|<seq>`,
  and decrypt to `{"seq", "data"}`.
- Errors are plain JSON `{"detail": "..."}` with generic messages: 400 cannot authenticate the message, 401 session/login/signature,
  403 not allowed, 409 replay/duplicate, 422 invalid fields, 429 account locked.

### 3. Endpoints (fields shown are the decrypted `data`)

| Path | Login | Request `data` | Response `data` |
|---|---|---|---|
| `/api/auth/register` | no | `username, password (≥10), full_name, public_key_pem` | `username, account_number, balance_cents, certificate_pem` |
| `/api/auth/login` | no | `username, password` | `username, account_number, certificate_pem` |
| `/api/auth/logout` | yes | `{}` | `message` (session key destroyed) |
| `/api/account/summary` | yes | `{}` | `username, full_name, account_number, balance_cents` |
| `/api/account/transactions` | yes | `{}` | `transactions: [{direction, receipt, signature}]` |
| `/api/recipients/list` | yes | `{}` | `recipients: [{id, account_number, nickname}]` |
| `/api/recipients/add` | yes | `account_number, nickname` | `id, account_number, nickname` |
| `/api/recipients/remove` | yes | `recipient_id` | `message` |
| `/api/transfers` | yes | `payment, signature` (below) | `receipt, signature, balance_cents` |
| `/api/notifications` | yes | `{}` | `notifications: [{notification, signature}]` |

A transfer can only go to a saved recipient. Amounts are integer cents (`10000` = $100.00), currency `CAD`.

### 4. Transfer request

```json
{
  "payment": {
    "payment_id": "<random UUIDv4>",
    "sender_account": "1234567890",
    "recipient_account": "0987654321",
    "amount_cents": 10000,
    "currency": "CAD",
    "nonce": "<base64 of 16 random bytes>",
    "timestamp": 1795000000
  },
  "signature": "<customer ECDSA signature over canonical JSON of payment>"
}
```

The bank checks the customer certificate, the signature, account ownership, timestamp freshness, replay
(payment ID and nonce), the recipient list and the funds. It then updates both balances, logs the
transfer and returns a signed receipt (containing `request_hash = SHA-256(canonical payment)`).
The recipient gets a signed `CREDIT` notification. Verify both with the bank certificate's key.
