"""Talks to the bank's API on behalf of one customer device.

Every backend endpoint has one method here. Each call is recorded step by step (`Call`), so the
interface can show what the customer sees, what travels on the network, and every check made.
"""

import json
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field

import httpx
from cryptography.exceptions import InvalidTag

from . import crypto, trust
from .crypto import b64d, b64e, canonical_json, sha256_hex
from .device import DeviceStore
from .trust import TrustError

CURRENCY = "CAD"


class BankError(Exception):
    """The bank refused the request."""

    def __init__(self, status: int, detail):
        self.status = status
        self.detail = detail
        super().__init__(self.message)

    @property
    def message(self) -> str:
        if isinstance(self.detail, list):  # validation errors: [{"loc": [...], "msg": "..."}]
            return "; ".join(f"{'.'.join(map(str, d.get('loc', [])))}: {d.get('msg', '')}" for d in self.detail)
        return str(self.detail)

    @property
    def session_lost(self) -> bool:
        return self.status == 401 and self.message in ("Invalid or expired secure session", "Login required")


class BankUnreachable(Exception):
    """The backend is not running or did not answer."""


@dataclass
class Step:
    actor: str  # customer | bank | ca | attacker
    title: str
    algorithm: str = ""
    detail: dict = field(default_factory=dict)
    ok: bool = True


@dataclass
class Call:
    id: int
    label: str
    method: str
    path: str
    at: float = field(default_factory=time.time)
    status: int | None = None
    steps: list[Step] = field(default_factory=list)
    sent_plain: dict | None = None
    sent_wire: dict | None = None
    got_wire: dict | None = None
    got_plain: dict | None = None
    error: str | None = None

    def step(self, *args, **kwargs) -> None:
        self.steps.append(Step(*args, **kwargs))


def _hide_secrets(data: dict) -> dict:
    """The protocol log must never show a password."""
    return {k: ("•" * 10 if k == "password" else v) for k, v in data.items()}


class BankClient:
    def __init__(self, base_url: str, store: DeviceStore, transport: httpx.BaseTransport | None = None):
        # trust_env=False: never send banking traffic through a proxy configured on the computer.
        self.http = httpx.Client(base_url=base_url, timeout=15, trust_env=False, transport=transport)
        self.store = store
        self.lock = threading.RLock()
        self.log: deque[Call] = deque(maxlen=60)
        self.last_shown = 0  # last call already shown in the "Behind the scenes" panel
        self._next_call = 1
        self.ca_cert = None
        self.bank_cert = None
        self.reset()

    # ------------------------------------------------------------ state

    def reset(self) -> None:
        """Forget the session key and everything that depends on it."""
        self.session_id: str | None = None
        self.key: bytes | None = None
        self.seq = 0
        self.expires_at = 0
        self.handshake_info: dict = {}
        self.username: str | None = None
        self.account_number: str | None = None
        self.signing_key = None
        self.certificate = None
        self.last_transfer: dict | None = None

    @property
    def connected(self) -> bool:
        return self.key is not None and time.time() < self.expires_at

    @property
    def logged_in(self) -> bool:
        return self.connected and self.username is not None

    def key_fingerprint(self) -> str:
        """A hash of the session key: enough to compare two keys, useless for decrypting."""
        return sha256_hex(b"fingerprint|" + self.key)[:32] if self.key else ""

    # ------------------------------------------------------------ plumbing

    def _new_call(self, label: str, method: str, path: str) -> Call:
        call = Call(self._next_call, label, method, path)
        self._next_call += 1
        self.log.append(call)
        return call

    def raw(self, method: str, path: str, body: dict | None = None) -> httpx.Response:
        """One plain HTTP request, with no protection added."""
        try:
            return self.http.request(method, path, json=body)
        except httpx.HTTPError as error:
            raise BankUnreachable("The bank's server does not answer. Is the backend running?") from error

    @staticmethod
    def _json(response: httpx.Response) -> dict:
        try:
            body = response.json()
        except ValueError:
            body = None
        return body if isinstance(body, dict) else {"detail": f"Unexpected answer (HTTP {response.status_code})"}

    def _public(self, label: str, method: str, path: str, body: dict | None = None) -> tuple[Call, dict]:
        """Call one of the unencrypted endpoints (certificates, handshake, health)."""
        call = self._new_call(label, method, path)
        call.sent_wire = call.sent_plain = body
        try:
            response = self.raw(method, path, body)
        except BankUnreachable as error:
            call.error = str(error)
            raise
        call.status = response.status_code
        call.got_wire = call.got_plain = self._json(response)
        if response.status_code != 200:
            error = BankError(response.status_code, call.got_wire.get("detail"))
            call.error = error.message
            raise error
        return call, call.got_wire

    def envelope(self, path: str, data: dict, seq: int | None = None) -> dict:
        """Encrypt a request: AES-256-GCM, bound to this session and this endpoint."""
        if self.key is None:
            raise BankError(401, "Invalid or expired secure session")
        if seq is None:
            self.seq += 1
            seq = self.seq
        aad = f"request|{self.session_id}|{path}".encode()
        nonce, ciphertext = crypto.encrypt(self.key, canonical_json({"seq": seq, "data": data}), aad)
        return {"session_id": self.session_id, "nonce": b64e(nonce), "ciphertext": b64e(ciphertext)}

    def open(self, path: str, seq: int, body: dict) -> dict:
        """Decrypt a response. Raises TrustError if it was altered, or answers another request."""
        aad = f"response|{self.session_id}|{path}|{seq}".encode()
        try:
            message = json.loads(crypto.decrypt(self.key, b64d(body["nonce"]), b64d(body["ciphertext"]), aad))
            if message["seq"] != seq:
                raise ValueError("wrong sequence number")
            return message["data"]
        except (InvalidTag, ValueError, KeyError, TypeError) as error:
            raise TrustError("The bank's answer could not be authenticated (altered or not from the bank)") from error

    def _secure(self, label: str, path: str, data: dict | None = None, before: list[Step] = ()) -> tuple[Call, dict]:
        """Call one of the encrypted endpoints."""
        data = data or {}
        with self.lock:
            call = self._new_call(label, "POST", path)
            call.steps.extend(before)
            call.sent_plain = _hide_secrets(data)
            envelope = self.envelope(path, data)
            seq = self.seq
            call.sent_plain = {"seq": seq, "data": _hide_secrets(data)}
            call.sent_wire = envelope
            call.step("customer", "Encrypt the request", "AES-256-GCM", {
                "Nonce (12 random bytes)": envelope["nonce"],
                "Associated data": f"request|{self.session_id}|{path}",
                "Sequence number": seq,
            })
            try:
                response = self.raw("POST", path, envelope)
            except BankUnreachable as error:
                call.error = str(error)
                raise
            call.status = response.status_code
            call.got_wire = self._json(response)

            if response.status_code != 200:
                error = BankError(response.status_code, call.got_wire.get("detail"))
                call.error = error.message
                call.step("bank", "Request rejected", f"HTTP {error.status}", {"Reason": error.message}, ok=False)
                if error.session_lost:
                    self.reset()
                raise error

            call.step("bank", "Check the tag and the sequence number, then answer", "AES-256-GCM")
            try:
                call.got_plain = self.open(path, seq, call.got_wire)
            except TrustError as error:
                call.error = str(error)
                call.step("customer", "Response rejected", "AES-256-GCM", {"Reason": str(error)}, ok=False)
                raise
            call.step("customer", "Decrypt the answer and check its tag", "AES-256-GCM", {
                "Associated data": f"response|{self.session_id}|{path}|{seq}",
            })
            return call, call.got_plain

    def check_bank_signature(self, document: dict, signature: str) -> bool:
        """Was this receipt or notification really signed by the bank?"""
        try:
            return crypto.verify(self.bank_cert.public_key(), b64d(signature), canonical_json(document))
        except ValueError:
            return False

    # ------------------------------------------------------------ 1. trust and secure channel

    def health(self) -> dict:
        return self._public("Health check", "GET", "/api/health")[1]

    def load_certificates(self) -> None:
        """Fetch both certificates and verify them against the CA this device trusts."""
        call, ca_body = self._public("Get the CA certificate", "GET", "/api/pki/ca-certificate")
        pinned = self.store.pinned_ca()
        try:
            ca = trust.load(ca_body["certificate_pem"])
            trust.check_ca(ca, pinned)
        except (TrustError, KeyError) as error:
            call.error = str(error)
            call.step("customer", "CA certificate rejected", "X.509", {"Reason": str(error)}, ok=False)
            raise TrustError(str(error)) from error
        if pinned is None:
            call.step("customer", "First contact: pin this CA as the trust anchor", "SHA-256 fingerprint",
                      {"Fingerprint": trust.fingerprint(ca)})
        else:
            call.step("customer", "Same CA as the pinned trust anchor", "SHA-256 fingerprint",
                      {"Fingerprint": trust.fingerprint(ca)})

        call, bank_body = self._public("Get the bank certificate", "GET", "/api/pki/bank-certificate")
        try:
            bank = trust.load(bank_body["certificate_pem"])
            trust.check_issued(bank, ca, trust.BANK_NAME, "bank")
        except (TrustError, KeyError) as error:
            call.error = str(error)
            call.step("customer", "Bank certificate rejected", "X.509 + ECDSA", {"Reason": str(error)}, ok=False)
            raise TrustError(str(error)) from error
        call.step("ca", "Certified the bank's public key", "X.509", {"Subject": bank.subject.rfc4514_string()})
        call.step("customer", "Verify the CA's signature, name and dates", "X.509 + ECDSA",
                  {"Fingerprint": trust.fingerprint(bank)})

        if pinned is None:
            self.store.pin_ca(ca_body["certificate_pem"])
        self.ca_cert, self.bank_cert = ca, bank

    def connect(self) -> None:
        """Verify the bank, then agree on a session key (authenticated ephemeral ECDH)."""
        with self.lock:
            self.reset()
            self.load_certificates()

            ephemeral = crypto.new_key()
            client_raw = crypto.public_raw(ephemeral.public_key())
            call, answer = self._public("Handshake", "POST", "/api/session/handshake",
                                        {"client_public_key": b64e(client_raw)})
            call.step("customer", "Generate an ephemeral key pair", "ECDH P-256", {"Public key": b64e(client_raw)})
            try:
                session_id = answer["session_id"]
                server_raw = b64d(answer["server_public_key"])
                signature = b64d(answer["signature"])
                server_public = crypto.public_from_raw(server_raw)
            except (KeyError, ValueError) as error:
                raise TrustError("The bank's handshake answer is malformed") from error
            call.step("bank", "Generate its own ephemeral key and sign the transcript", "ECDH P-256 + ECDSA",
                      {"Public key": b64e(server_raw)})

            transcript = crypto.HANDSHAKE_LABEL + client_raw + server_raw + session_id.encode()
            if not crypto.verify(self.bank_cert.public_key(), signature, transcript):
                call.error = "The handshake signature is invalid: this is not the real bank"
                call.step("customer", "Handshake rejected", "ECDSA P-256 / SHA-256", {"Reason": call.error}, ok=False)
                raise TrustError(call.error)
            call.step("customer", "Verify the bank's signature with its certified key", "ECDSA P-256 / SHA-256",
                      {"Transcript (SHA-256)": sha256_hex(transcript), "Signature": answer["signature"]})

            self.key = crypto.derive_session_key(ephemeral, server_public, session_id)
            self.session_id = session_id
            self.expires_at = int(answer["expires_at"])
            call.step("customer", "Derive the session key (the bank derives the same one)",
                      "ECDH + HKDF-SHA256 → AES-256", {"Session key fingerprint": self.key_fingerprint()})
            self.handshake_info = {
                "Session ID": session_id,
                "Customer ephemeral public key": b64e(client_raw),
                "Bank ephemeral public key": b64e(server_raw),
                "Bank signature on the transcript": answer["signature"],
                "Session key fingerprint": self.key_fingerprint(),
                "Expires": time.strftime("%H:%M:%S", time.localtime(self.expires_at)),
            }

    # ------------------------------------------------------------ 2. registration and login

    def register(self, username: str, password: str, full_name: str) -> dict:
        """Create the key pair on this device; only the public key is sent."""
        key = crypto.new_key()
        before = [Step("customer", "Generate the signing key pair on this device", "ECDSA P-256",
                       {"Sent to the bank": "public key only"})]
        with self.lock:
            call, result = self._secure("Register", "/api/auth/register", {
                "username": username, "password": password, "full_name": full_name,
                "public_key_pem": crypto.public_pem(key.public_key()),
            }, before)
            cert = trust.load(result["certificate_pem"])
            trust.check_issued(cert, self.ca_cert, username, "customer")
            if crypto.public_raw(cert.public_key()) != crypto.public_raw(key.public_key()):
                raise TrustError("The issued certificate does not contain this device's public key")
            call.step("ca", "Certified the customer's public key", "X.509",
                      {"Fingerprint": trust.fingerprint(cert)})
            self.store.save_key(username, key, password)
            call.step("customer", "Store the private key, encrypted with the password", "PKCS#8 (encrypted)")
            if self.store.folder is None:
                self.signing_key = key  # throwaway device: keep it in memory
            return result

    def login(self, username: str, password: str) -> dict:
        with self.lock:
            call, result = self._secure("Log in", "/api/auth/login", {"username": username, "password": password})
            cert = trust.load(result["certificate_pem"])
            trust.check_issued(cert, self.ca_cert, username, "customer")
            key = self.store.load_key(username, password) or (
                self.signing_key if self.store.folder is None else None)
            if key is not None and crypto.public_raw(cert.public_key()) != crypto.public_raw(key.public_key()):
                key = None
            self.username, self.account_number = result["username"], result["account_number"]
            self.certificate, self.signing_key = cert, key
            if key is not None:
                call.step("customer", "Unlock the private key; it matches the certificate", "PKCS#8 (encrypted)")
            else:
                call.step("customer", "No private key for this customer on this device", "", {
                    "Effect": "the account can be viewed, but payments cannot be signed"}, ok=False)
            return result

    def logout(self) -> str:
        with self.lock:
            _, result = self._secure("Log out", "/api/auth/logout")
            self.reset()
            return result["message"]

    # ------------------------------------------------------------ 3. account and recipients

    def summary(self) -> dict:
        return self._secure("Account summary", "/api/account/summary")[1]

    def recipients(self) -> list[dict]:
        return self._secure("List recipients", "/api/recipients/list")[1]["recipients"]

    def add_recipient(self, account_number: str, nickname: str) -> dict:
        return self._secure("Add a recipient", "/api/recipients/add",
                            {"account_number": account_number, "nickname": nickname})[1]

    def remove_recipient(self, recipient_id: int) -> str:
        return self._secure("Remove a recipient", "/api/recipients/remove",
                            {"recipient_id": recipient_id})[1]["message"]

    def transactions(self) -> list[dict]:
        """History; each receipt's bank signature is verified here."""
        call, result = self._secure("Transaction history", "/api/account/transactions")
        items = result["transactions"]
        for item in items:
            item["verified"] = self.check_bank_signature(item["receipt"], item["signature"])
        good = sum(item["verified"] for item in items)
        call.step("customer", f"Verify the bank's signature on {len(items)} receipt(s)", "ECDSA P-256 / SHA-256",
                  {"Valid": f"{good} of {len(items)}"}, ok=good == len(items))
        return items

    def notifications(self) -> list[dict]:
        call, result = self._secure("Notifications", "/api/notifications")
        items = result["notifications"]
        for item in items:
            item["verified"] = self.check_bank_signature(item["notification"], item["signature"])
        good = sum(item["verified"] for item in items)
        call.step("customer", f"Verify the bank's signature on {len(items)} notification(s)",
                  "ECDSA P-256 / SHA-256", {"Valid": f"{good} of {len(items)}"}, ok=good == len(items))
        return items

    # ------------------------------------------------------------ 4. payments

    def build_payment(self, recipient: str, amount_cents: int, **overrides) -> dict:
        return {
            "payment_id": str(uuid.uuid4()),
            "sender_account": self.account_number,
            "recipient_account": recipient,
            "amount_cents": amount_cents,
            "currency": CURRENCY,
            "nonce": b64e(crypto.random_bytes(16)),
            "timestamp": int(time.time()),
            **overrides,
        }

    def sign_payment(self, payment: dict) -> str:
        if self.signing_key is None:
            raise TrustError("This device does not hold your private key, so it cannot sign payments")
        return b64e(crypto.sign(self.signing_key, canonical_json(payment)))

    def send_payment(self, payment: dict, signature: str, label: str = "Transfer", fresh: bool = True) -> dict:
        """fresh=False: an old payment and signature are being reused (attack demonstration)."""
        signed_bytes = canonical_json(payment)
        before = [
            Step("customer", "Add a payment ID, random value and timestamp", "UUIDv4 + 128-bit nonce", {
                "Payment ID": payment["payment_id"], "Nonce": payment["nonce"], "Timestamp": payment["timestamp"]}),
            Step("customer", "Sign the payment with the customer's private key", "ECDSA P-256 / SHA-256", {
                "SHA-256 of the payment": sha256_hex(signed_bytes), "Signature": signature}),
        ] if fresh else [
            Step("attacker", "Reuse an earlier payment and its signature", "", {
                "Payment ID": payment["payment_id"], "Amount (cents)": payment["amount_cents"],
                "Old signature": signature}),
        ]
        call, result = self._secure(label, "/api/transfers",
                                    {"payment": payment, "signature": signature}, before)
        receipt = result["receipt"]
        result["verified"] = self.check_bank_signature(receipt, result["signature"])
        result["hash_matches"] = receipt.get("request_hash") == sha256_hex(signed_bytes)
        call.step("bank", "Check certificate, signature, owner, freshness, replay, recipient and funds; "
                          "update both balances; sign the receipt", "ECDSA + SHA-256 + AES-GCM at rest")
        call.step("customer", "Verify the bank's signature on the receipt", "ECDSA P-256 / SHA-256",
                  {"Signature": result["signature"]}, ok=result["verified"])
        call.step("customer", "The receipt is for exactly the request that was signed", "SHA-256",
                  {"request_hash": receipt.get("request_hash", "")}, ok=result["hash_matches"])
        if not (result["verified"] and result["hash_matches"]):
            raise TrustError("The bank's receipt is not authentic")
        return result

    def transfer(self, recipient: str, amount_cents: int) -> dict:
        with self.lock:
            payment = self.build_payment(recipient, amount_cents)
            signature = self.sign_payment(payment)
            result = self.send_payment(payment, signature)
            self.last_transfer = {"payment": payment, "payment_signature": signature, **result}
            return self.last_transfer
