"""Runs the backend's own functions, one by one, with visible inputs and outputs.

The backend modules are imported as they are (nothing is copied) and executed in a sandbox:
a temporary folder with its own CA, bank keys and database. The real bank is never touched.
"""

import ast
import contextlib
import datetime as dt
import importlib
import inspect
import os
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .. import settings

_lock = threading.Lock()


class BackendMissing(Exception):
    pass


def backend(module: str):
    """Import a module of the backend, e.g. backend("crypto")."""
    folder = str(settings.BACKEND_DIR)
    if not (settings.BACKEND_DIR / "app" / "crypto.py").exists():
        raise BackendMissing(f"The backend folder was not found at {folder}")
    if folder not in sys.path:
        sys.path.append(folder)
        os.environ.setdefault("BANK_KEY_PASSPHRASE", "sandbox-passphrase")  # this process only, never the real one
    return importlib.import_module(f"app.{module}")


@contextlib.contextmanager
def sandbox():
    """Point the backend modules at a throwaway folder while a demonstration runs."""
    with _lock, tempfile.TemporaryDirectory(prefix="sdb-sandbox-") as folder:
        config, pki = backend("config"), backend("pki")
        saved = config.DATA_DIR, config.DB_PATH, config.KEY_DIR, config.KEY_PASSPHRASE, pki._keystore
        config.DATA_DIR = Path(folder)
        config.DB_PATH, config.KEY_DIR = Path(folder) / "bank.db", Path(folder) / "keys"
        config.KEY_PASSPHRASE = "sandbox-passphrase"
        try:
            yield Path(folder)
        finally:
            config.DATA_DIR, config.DB_PATH, config.KEY_DIR, config.KEY_PASSPHRASE, pki._keystore = saved


@dataclass
class Demo:
    id: str
    module: str
    functions: list[str]
    title: str
    goal: str
    run: callable
    rows: list[tuple[str, str]] = field(default_factory=list)
    checks: list[tuple[str, bool]] = field(default_factory=list)
    error: str | None = None
    source: list[tuple[str, str]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.error is None and bool(self.checks) and all(ok for _, ok in self.checks)


_DEMOS: list[tuple] = []


def demo(module: str, functions: str, title: str, goal: str):
    def register(function):
        _DEMOS.append((function.__name__, module, functions.split(), title, goal, function))
        return function
    return register


def fails(function, *errors) -> bool:
    """True if the call is refused with one of the expected errors."""
    try:
        function()
    except errors:
        return True
    return False


def hx(data: bytes, length: int = 48) -> str:
    text = data.hex()
    return text if len(text) <= length else f"{text[:length]}… ({len(data)} bytes)"


def cut(text: str, length: int = 88) -> str:
    return text if len(text) <= length else f"{text[:length]}…"


# ============================================================ crypto.py

@demo("crypto", "b64e b64d canonical_json", "Encoding", "Same content always gives the same bytes, so signatures are reproducible")
def encoding(d):
    c = backend("crypto")
    first, second = {"amount": 100, "to": "Bob"}, {"to": "Bob", "amount": 100}
    encoded = c.canonical_json(first)
    d.rows += [("Object 1", str(first)), ("Object 2 (other order)", str(second)),
               ("canonical_json of both", encoded.decode()), ("b64e", c.b64e(encoded))]
    d.checks += [("Both objects give identical bytes", encoded == c.canonical_json(second)),
                 ("b64d(b64e(x)) gives x back", c.b64d(c.b64e(encoded)) == encoded),
                 ("Invalid base64 is refused", fails(lambda: c.b64d("not base64!"), ValueError))]


@demo("crypto", "sha256_hex", "SHA-256 hashing", "Integrity: any change gives a completely different hash")
def hashing(d):
    c = backend("crypto")
    one, two = c.sha256_hex(b"Pay Bob $100"), c.sha256_hex(b"Pay Bob $900")
    bits = bin(int(one, 16) ^ int(two, 16)).count("1")
    d.rows += [("SHA-256 of 'Pay Bob $100'", one), ("SHA-256 of 'Pay Bob $900'", two),
               ("Different bits", f"{bits} of 256 (about half: avalanche effect)")]
    d.checks += [("Same input gives the same hash", one == c.sha256_hex(b"Pay Bob $100")),
                 ("One changed character changes the hash", one != two),
                 ("Matches the published test vector for 'abc'", c.sha256_hex(b"abc").startswith("ba7816bf8f01cfea"))]


@demo("crypto", "aead_encrypt aead_decrypt", "AES-256-GCM", "Confidentiality and integrity in one operation")
def aes_gcm(d):
    from cryptography.exceptions import InvalidTag
    c, key, text, aad = backend("crypto"), os.urandom(32), b"Transfer $100.00 to Bob", b"request|session|/api/transfers"
    nonce, ct = c.aead_encrypt(key, text, aad)
    nonce2, ct2 = c.aead_encrypt(key, text, aad)
    flipped = bytes([ct[0] ^ 1]) + ct[1:]
    d.rows += [("Plaintext", text.decode()), ("Nonce (random)", hx(nonce)), ("Ciphertext + 16-byte tag", hx(ct, 96)),
               ("Same text encrypted again", hx(ct2, 96)), ("Decrypted", c.aead_decrypt(key, nonce, ct, aad).decode())]
    d.checks += [("Decryption gives the original text", c.aead_decrypt(key, nonce, ct, aad) == text),
                 ("Plaintext is not visible in the ciphertext", text not in ct),
                 ("Same text twice gives different ciphertexts", ct != ct2 and nonce != nonce2),
                 ("One flipped bit is detected", fails(lambda: c.aead_decrypt(key, nonce, flipped, aad), InvalidTag)),
                 ("Wrong key is refused", fails(lambda: c.aead_decrypt(os.urandom(32), nonce, ct, aad), InvalidTag)),
                 ("Wrong associated data is refused",
                  fails(lambda: c.aead_decrypt(key, nonce, ct, b"request|session|/api/notifications"), InvalidTag))]


@demo("crypto", "FieldCipher", "Encrypted database fields", "Encryption at rest, bound to the row it belongs to")
def field_cipher(d):
    from cryptography.exceptions import InvalidTag
    c = backend("crypto")
    cipher = c.FieldCipher(os.urandom(32))
    token = cipher.encrypt("100000", "accounts.balance:1111111111")
    d.rows += [("Value", "100000 (cents)"), ("Context (associated data)", "accounts.balance:1111111111"),
               ("Stored in the database", token),
               ("Decrypted in the right row", cipher.decrypt(token, "accounts.balance:1111111111"))]
    d.checks += [("Decryption in the right row works", cipher.decrypt(token, "accounts.balance:1111111111") == "100000"),
                 ("Moved to another account's row: refused",
                  fails(lambda: cipher.decrypt(token, "accounts.balance:2222222222"), InvalidTag)),
                 ("Wrong storage key: refused",
                  fails(lambda: c.FieldCipher(os.urandom(32)).decrypt(token, "accounts.balance:1111111111"), InvalidTag))]


@demo("crypto", "generate_ec_key public_key_to_raw public_key_from_raw", "P-256 keys", "Key pairs and safe import of public keys")
def ec_keys(d):
    c = backend("crypto")
    key = c.generate_ec_key()
    raw = c.public_key_to_raw(key.public_key())
    again = c.public_key_from_raw(raw)
    d.rows += [("Curve", key.curve.name), ("Public key (uncompressed point)", hx(raw, 96))]
    d.checks += [("65 bytes starting with 04", len(raw) == 65 and raw[0] == 4),
                 ("Export and import give the same key", c.public_key_to_raw(again) == raw),
                 ("A point that is not on the curve is refused",
                  fails(lambda: c.public_key_from_raw(b"\x04" + b"\x01" * 64), ValueError))]


@demo("crypto", "derive_session_key", "ECDH + HKDF", "Both sides compute the same AES key without sending it")
def key_exchange(d):
    c = backend("crypto")
    customer, bank, eve = c.generate_ec_key(), c.generate_ec_key(), c.generate_ec_key()
    k_customer = c.derive_session_key(customer, bank.public_key(), b"session-1")
    k_bank = c.derive_session_key(bank, customer.public_key(), b"session-1")
    k_eve = c.derive_session_key(eve, bank.public_key(), b"session-1")
    k_other = c.derive_session_key(customer, bank.public_key(), b"session-2")
    d.rows += [("Key computed by the customer", hx(k_customer, 64)), ("Key computed by the bank", hx(k_bank, 64)),
               ("Key computed by an eavesdropper", hx(k_eve, 64)), ("Same keys, other session ID", hx(k_other, 64)),
               ("Note", "sandbox keys, created for this demonstration only")]
    d.checks += [("Customer and bank have the same key", k_customer == k_bank),
                 ("The key has 256 bits", len(k_customer) == 32),
                 ("The eavesdropper's key is different", k_eve != k_customer),
                 ("Another session ID gives another key", k_other != k_customer)]


@demo("crypto", "sign verify", "ECDSA signatures", "Authenticity, integrity and non-repudiation")
def signatures(d):
    c = backend("crypto")
    alice, mallory, text = c.generate_ec_key(), c.generate_ec_key(), b'{"amount_cents":10000,"to":"Bob"}'
    sig = c.sign(alice, text)
    d.rows += [("Message", text.decode()), ("Signature (r‖s, 64 bytes)", hx(sig, 128))]
    d.checks += [("Valid signature is accepted", c.verify(alice.public_key(), sig, text)),
                 ("Altered message is refused", not c.verify(alice.public_key(), sig, text.replace(b"10000", b"90000"))),
                 ("Altered signature is refused", not c.verify(alice.public_key(), bytes([sig[0] ^ 1]) + sig[1:], text)),
                 ("Another person's key is refused", not c.verify(mallory.public_key(), sig, text)),
                 ("Truncated signature is refused", not c.verify(alice.public_key(), sig[:63], text))]


@demo("crypto", "hash_password verify_password", "Password hashing (scrypt)", "Slow and salted: stolen hashes are expensive to crack")
def passwords(d):
    c = backend("crypto")
    start = time.perf_counter()
    one = c.hash_password("correct-horse-battery")
    elapsed = (time.perf_counter() - start) * 1000
    two = c.hash_password("correct-horse-battery")
    d.rows += [("Password", "correct-horse-battery"), ("Stored value", one), ("Same password, stored again", two),
               ("Time for one guess", f"{elapsed:.0f} ms, 16 MB of memory")]
    d.checks += [("Correct password is accepted", c.verify_password("correct-horse-battery", one)),
                 ("Wrong password is refused", not c.verify_password("correct-horse-batterz", one)),
                 ("Same password gives different hashes (salt)", one != two),
                 ("The password is not in the stored value", "correct-horse" not in one),
                 ("A corrupted record is refused", not c.verify_password("correct-horse-battery", "garbage"))]


# ============================================================ pki.py

@demo("pki", "init_keystore keystore KeyStore", "Key store", "CA and bank keys are created once and stored encrypted")
def key_store(d):
    with sandbox() as folder:
        pki, c = backend("pki"), backend("crypto")
        first = pki.init_keystore()
        raw = c.public_key_to_raw(first.bank_key.public_key())
        for name in ("ca_key.pem", "bank_key.pem", "ca_cert.pem", "bank_cert.pem"):
            d.rows.append((f"keys/{name}", (folder / "keys" / name).read_text().splitlines()[0]))
        d.rows.append(("keys/storage.salt", f"{(folder / 'keys' / 'storage.salt').stat().st_size} random bytes; "
                                            "the storage key itself is never written"))
        second = pki.init_keystore()
        token = first.storage.encrypt("hello", "demo")
        backend("config").KEY_PASSPHRASE = "wrong-passphrase"
        d.checks += [("Private keys are encrypted on disk", all(
                        "BEGIN ENCRYPTED PRIVATE KEY" in (folder / "keys" / n).read_text()
                        for n in ("ca_key.pem", "bank_key.pem"))),
                     ("After a restart the same keys are loaded",
                      c.public_key_to_raw(second.bank_key.public_key()) == raw),
                     ("keystore() returns the loaded key store", pki.keystore() is second),
                     ("After a restart stored data can still be read", second.storage.decrypt(token, "demo") == "hello"),
                     ("A wrong passphrase cannot open the keys", fails(pki.init_keystore, ValueError))]


@demo("pki", "cert_to_pem cert_fingerprint verify_certificate", "Certificates of the CA and the bank", "The CA vouches for the bank's public key")
def certificates(d):
    from cryptography import x509
    with sandbox():
        pki = backend("pki")
        ks = pki.init_keystore()
        pem = pki.cert_to_pem(ks.bank_cert)
        d.rows += [("CA", ks.ca_cert.subject.rfc4514_string()), ("Bank", ks.bank_cert.subject.rfc4514_string()),
                   ("Bank certificate issued by", ks.bank_cert.issuer.rfc4514_string()),
                   ("cert_to_pem", pem.splitlines()[0]), ("cert_fingerprint", pki.cert_fingerprint(ks.bank_cert))]
        d.checks += [("The bank's certificate is valid", pki.verify_certificate(ks.bank_cert)),
                     ("PEM can be read back", x509.load_pem_x509_certificate(pem.encode()) == ks.bank_cert),
                     ("CA and bank fingerprints differ",
                      pki.cert_fingerprint(ks.ca_cert) != pki.cert_fingerprint(ks.bank_cert))]


@demo("pki", "issue_customer_certificate", "Customer certificates", "The CA certifies the customer's public key at registration")
def customer_certificates(d):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    with sandbox():
        pki, c = backend("pki"), backend("crypto")
        ks = pki.init_keystore()
        key = c.generate_ec_key()
        cert = pki.issue_customer_certificate(key.public_key(), "alice")
        now = dt.datetime.now(dt.timezone.utc)

        def build(signer, start, end):
            return (x509.CertificateBuilder().subject_name(cert.subject).issuer_name(ks.ca_cert.subject)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(start).not_valid_after(end).sign(signer, hashes.SHA256()))

        forged = build(c.generate_ec_key(), now - dt.timedelta(days=1), now + dt.timedelta(days=1))
        expired = build(ks.ca_key, now - dt.timedelta(days=10), now - dt.timedelta(days=1))
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        d.rows += [("Subject", cert.subject.rfc4514_string()), ("Issuer", cert.issuer.rfc4514_string()),
                   ("Valid until", cert.not_valid_after_utc.strftime("%Y-%m-%d"))]
        d.checks += [("Issued certificate is valid", pki.verify_certificate(cert)),
                     ("Key usage: signature and non-repudiation", usage.digital_signature and usage.content_commitment),
                     ("A customer cannot issue certificates", not usage.key_cert_sign),
                     ("Forged by another CA: refused", not pki.verify_certificate(forged)),
                     ("Expired: refused", not pki.verify_certificate(expired))]


@demo("pki", "load_customer_public_key", "Import of customer keys", "Only EC P-256 keys are accepted")
def customer_keys(d):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    def pem(key):
        return key.public_key().public_bytes(serialization.Encoding.PEM,
                                             serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    pki, c = backend("pki"), backend("crypto")
    good = c.generate_ec_key()
    d.rows += [("Accepted", "EC P-256"), ("Refused", "EC P-384, RSA-2048, text that is not a key")]
    d.checks += [("P-256 key is accepted",
                  c.public_key_to_raw(pki.load_customer_public_key(pem(good))) == c.public_key_to_raw(good.public_key())),
                 ("P-384 key is refused", fails(lambda: pki.load_customer_public_key(
                     pem(ec.generate_private_key(ec.SECP384R1()))), ValueError)),
                 ("RSA key is refused", fails(lambda: pki.load_customer_public_key(
                     pem(rsa.generate_private_key(public_exponent=65537, key_size=2048))), ValueError)),
                 ("Text is refused", fails(lambda: pki.load_customer_public_key("hello"), ValueError))]


# ============================================================ database.py and bank.py

def _sandbox_customer(conn, username, account, cents):
    pki, c, bank = backend("pki"), backend("crypto"), backend("bank")
    cert = pki.issue_customer_certificate(c.generate_ec_key().public_key(), username)
    user_id = conn.execute(
        "INSERT INTO users (username, password_hash, full_name_enc, certificate_pem, created_at) VALUES (?,?,?,?,?)",
        (username, c.hash_password("sandbox-password"),
         pki.keystore().storage.encrypt(f"{username.title()} Sandbox", f"users.full_name:{username}"),
         pki.cert_to_pem(cert), int(time.time()))).lastrowid
    conn.execute("INSERT INTO accounts (account_number, user_id, balance_enc) VALUES (?,?,'')", (account, user_id))
    bank.write_balance(conn, account, cents)
    return user_id


@demo("database", "init_db connect get_db transaction", "Database", "All changes of a transfer happen together, or not at all")
def database(d):
    with sandbox() as folder:
        db, bank = backend("database"), backend("bank")
        backend("pki").init_keystore()
        db.init_db()
        with contextlib.closing(db.connect()) as conn:
            tables = [r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
            _sandbox_customer(conn, "alice", "1111111111", 100_000)
            with db.transaction(conn):
                bank.write_balance(conn, "1111111111", 90_000)
            committed = bank.read_balance(conn, "1111111111")
            with contextlib.suppress(RuntimeError), db.transaction(conn):
                bank.write_balance(conn, "1111111111", 0)
                raise RuntimeError("power failure in the middle of a transfer")
            rolled_back = bank.read_balance(conn, "1111111111")
        dependency = db.get_db()
        request_conn = next(dependency)
        usable = request_conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
        dependency.close()
        closed = fails(lambda: request_conn.execute("SELECT 1"), Exception)
        d.rows += [("Tables", ", ".join(tables)), ("Balance after a committed change", f"{committed} cents"),
                   ("Balance after an interrupted change", f"{rolled_back} cents")]
        d.checks += [("All five tables are created",
                      {"users", "accounts", "recipients", "transactions", "notifications"} <= set(tables)),
                     ("Committed change is saved", committed == 90_000),
                     ("Interrupted change is rolled back", rolled_back == 90_000),
                     ("get_db gives one connection per request and closes it", usable and closed)]


@demo("bank", "write_balance read_balance", "Encrypted balances", "Balances are unreadable in the database")
def balances(d):
    from cryptography.exceptions import InvalidTag
    with sandbox() as folder:
        db, bank = backend("database"), backend("bank")
        backend("pki").init_keystore()
        db.init_db()
        with contextlib.closing(db.connect()) as conn:
            _sandbox_customer(conn, "alice", "1111111111", 100_000)
            _sandbox_customer(conn, "bob", "2222222222", 9_999_900)
            stored = {r["account_number"]: r["balance_enc"] for r in conn.execute("SELECT * FROM accounts")}
            balance = bank.read_balance(conn, "1111111111")
            raw_file = (folder / "bank.db").read_bytes()
            conn.execute("UPDATE accounts SET balance_enc = ? WHERE account_number = ?",
                         (stored["2222222222"], "1111111111"))
            swapped = fails(lambda: bank.read_balance(conn, "1111111111"), InvalidTag)
        d.rows += [("Written", "100000 cents"), ("Stored in the database", stored["1111111111"]),
                   ("read_balance", f"{balance} cents"), ("Attack", "copy Bob's encrypted balance into Alice's row")]
        d.checks += [("The balance is read back correctly", balance == 100_000),
                     ("The balance is not readable in the database file", b"9999900" not in raw_file),
                     ("Swapped ciphertext is detected", swapped)]


@demo("bank", "get_user_account full_name", "Encrypted names", "Personal data is decrypted only when needed")
def names(d):
    with sandbox() as folder:
        db, bank = backend("database"), backend("bank")
        backend("pki").init_keystore()
        db.init_db()
        with contextlib.closing(db.connect()) as conn:
            user_id = _sandbox_customer(conn, "alice", "1111111111", 100_000)
            row = bank.get_user_account(conn, user_id)
            name = bank.full_name(row)
        d.rows += [("Stored", row["full_name_enc"]), ("full_name", name), ("Account", row["account_number"])]
        d.checks += [("The name is decrypted correctly", name == "Alice Sandbox"),
                     ("The name is not in the database file", b"Alice Sandbox" not in (folder / "bank.db").read_bytes()),
                     ("The right account is returned", row["account_number"] == "1111111111")]


@demo("bank", "bank_sign", "Bank signatures", "Receipts and notifications cannot be forged")
def bank_signature(d):
    with sandbox():
        c, pki, bank = backend("crypto"), backend("pki"), backend("bank")
        ks = pki.init_keystore()
        receipt = {"payment_id": "demo", "amount_cents": 10_000, "status": "COMPLETED"}
        sig = bank.bank_sign(receipt)
        key = ks.bank_cert.public_key()
        d.rows += [("Receipt", c.canonical_json(receipt).decode()), ("Signature", sig)]
        d.checks += [("Valid with the bank's certificate", c.verify(key, c.b64d(sig), c.canonical_json(receipt))),
                     ("Altered receipt is refused",
                      not c.verify(key, c.b64d(sig), c.canonical_json({**receipt, "amount_cents": 99_999}))),
                     ("Not valid with another key",
                      not c.verify(c.generate_ec_key().public_key(), c.b64d(sig), c.canonical_json(receipt)))]


# ============================================================ running and coverage

MODULES = {"crypto": "Cryptographic primitives", "pki": "Certificates and keys",
           "database": "Storage", "bank": "Account data and bank signatures"}

# Backend code that only makes sense inside a running server: shown by the live pages instead.
LIVE = {
    "routers.public.health": "Start page",
    "routers.public.ca_certificate": "Secure channel",
    "routers.public.bank_certificate": "Secure channel",
    "routers.public.handshake": "Secure channel",
    "routers.auth.register": "Register",
    "routers.auth.login": "Log in",
    "routers.auth.logout": "Log out",
    "routers.accounts.account_summary": "Overview",
    "routers.accounts.transaction_history": "Transactions",
    "routers.accounts.list_recipients": "Recipients",
    "routers.accounts.add_recipient": "Recipients",
    "routers.accounts.remove_recipient": "Recipients",
    "routers.accounts.notifications": "Notifications",
    "routers.transfers.create_transfer": "Send money, Attack lab",
    "secure_channel.SessionStore": "Secure channel, Log out",
    "secure_channel.Session": "Secure channel",
    "secure_channel.SecureContext": "Every encrypted page",
    "secure_channel.EncryptedRequest": "Protocol log",
    "secure_channel.EncryptedResponse": "Protocol log",
    "secure_channel.secure_channel": "Every encrypted page, Attack lab",
    "secure_channel.authenticated": "Every page after login, Attack lab",
    "main.lifespan": "Runs when the backend starts",
    "main.security_headers": "Every response",
    "schemas.Strict": "Attack lab (malformed input)",
    "schemas.HandshakeRequest": "Secure channel",
    "schemas.RegisterRequest": "Register, Attack lab",
    "schemas.LoginRequest": "Log in",
    "schemas.AddRecipientRequest": "Recipients, Attack lab",
    "schemas.RemoveRecipientRequest": "Recipients",
    "schemas.PaymentPayload": "Send money, Attack lab",
    "schemas.TransferRequest": "Send money, Attack lab",
}


def run_all() -> list[Demo]:
    results = []
    for name, module, functions, title, goal, function in _DEMOS:
        d = Demo(name, module, functions, title, goal, function)
        try:
            function(d)
            d.source = [(f, inspect.getsource(getattr(backend(module), f))) for f in functions]
        except BackendMissing:
            raise
        except Exception as error:  # show the failure instead of hiding it
            d.error = f"{type(error).__name__}: {error}"
        results.append(d)
    return results


def coverage() -> list[dict]:
    """Every public function and class in the backend, and where this interface uses it."""
    shown = {f"{module}.{f}": f"Backend functions · {title}"
             for _, module, functions, title, _, _ in _DEMOS for f in functions}
    shown.update(LIVE)
    rows = []
    root = settings.BACKEND_DIR / "app"
    for path in sorted(root.rglob("*.py")):
        module = ".".join(path.relative_to(root).with_suffix("").parts)
        for node in ast.parse(path.read_text()).body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and not node.name.startswith("_"):
                name = f"{module}.{node.name}"
                rows.append({"name": name, "kind": "class" if isinstance(node, ast.ClassDef) else "function",
                             "where": shown.get(name)})
    return rows
