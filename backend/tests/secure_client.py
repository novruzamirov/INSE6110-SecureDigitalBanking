"""Reference client implementing the customer side of the protocol.

Used by the tests, and a reference for the frontend (each step maps to a WebCrypto call).
"""

import base64
import json
import os
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from app.crypto import (aead_decrypt, aead_encrypt, b64d, b64e, canonical_json, derive_session_key,
                        generate_ec_key, public_key_from_raw, public_key_to_raw, sign, verify)
from app.routers.public import HANDSHAKE_LABEL


class SecureClient:
    def __init__(self, http):
        self.http = http  # anything with .get/.post (httpx.Client or FastAPI TestClient)
        self.signing_key = generate_ec_key()  # customer's private key, never sent to the server
        self.seq = 0
        self.session_id = None
        self.key = None
        self.bank_public_key = None

    # ---- step 2: secure channel
    def connect(self):
        ca = x509.load_pem_x509_certificate(self.http.get("/api/pki/ca-certificate").json()["certificate_pem"].encode())
        bank = x509.load_pem_x509_certificate(self.http.get("/api/pki/bank-certificate").json()["certificate_pem"].encode())
        bank.verify_directly_issued_by(ca)  # raises if the bank certificate was not signed by the CA
        self.bank_public_key = bank.public_key()

        eph = generate_ec_key()
        client_raw = public_key_to_raw(eph.public_key())
        r = self.http.post("/api/session/handshake", json={"client_public_key": b64e(client_raw)}).json()
        server_raw = b64d(r["server_public_key"])
        transcript = HANDSHAKE_LABEL + client_raw + server_raw + r["session_id"].encode()
        if not verify(self.bank_public_key, b64d(r["signature"]), transcript):
            raise RuntimeError("Handshake signature invalid: not talking to the real bank")
        self.session_id = r["session_id"]
        self.key = derive_session_key(eph, public_key_from_raw(server_raw), salt=self.session_id.encode())
        return self

    def envelope(self, path, data, seq=None):
        self.seq = self.seq + 1 if seq is None else seq
        aad = f"request|{self.session_id}|{path}".encode()
        nonce, ct = aead_encrypt(self.key, canonical_json({"seq": self.seq, "data": data}), aad)
        return {"session_id": self.session_id, "nonce": b64e(nonce), "ciphertext": b64e(ct)}

    def decrypt(self, path, body, seq=None):
        aad = f"response|{self.session_id}|{path}|{self.seq if seq is None else seq}".encode()
        message = json.loads(aead_decrypt(self.key, b64d(body["nonce"]), b64d(body["ciphertext"]), aad))
        return message["data"]

    def call(self, path, data=None):
        """Returns (status_code, decrypted data or plaintext error body)."""
        env = self.envelope(path, data or {})
        r = self.http.post(path, json=env)
        return r.status_code, (self.decrypt(path, r.json()) if r.status_code == 200 else r.json())

    # ---- customer operations
    def public_key_pem(self):
        return self.signing_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def register(self, username, password="correct-horse-battery", full_name="Test User"):
        return self.call("/api/auth/register", {"username": username, "password": password,
                                                 "full_name": full_name, "public_key_pem": self.public_key_pem()})

    def login(self, username, password="correct-horse-battery"):
        return self.call("/api/auth/login", {"username": username, "password": password})

    def build_payment(self, sender, recipient, amount_cents, **overrides):
        payment = {
            "payment_id": str(uuid.uuid4()),
            "sender_account": sender,
            "recipient_account": recipient,
            "amount_cents": amount_cents,
            "currency": "CAD",
            "nonce": base64.b64encode(os.urandom(16)).decode(),
            "timestamp": int(time.time()),
            **overrides,
        }
        return {"payment": payment, "signature": b64e(sign(self.signing_key, canonical_json(payment)))}

    def verify_bank_signature(self, document, signature):
        return verify(self.bank_public_key, b64d(signature), canonical_json(document))
