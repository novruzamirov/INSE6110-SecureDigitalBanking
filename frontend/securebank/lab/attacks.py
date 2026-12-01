"""Attacks on the running bank. Each one is really sent; the verdict comes from the real answer.

Where it makes sense, the same request is first sent unmodified (the control): this proves the
attack fails because of the attack, not because the request was broken in the first place.
All attacks use throwaway customers named lab_..., never the customers of the demo.
"""

import datetime as dt
import json
import secrets
import time
from dataclasses import dataclass, field

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from ..client import BankClient, BankError, TrustError, crypto
from ..client.crypto import b64d, b64e, canonical_json
from ..client.device import DeviceStore

GROUPS = [
    ("eavesdropping", "Eavesdropping", "Someone records the network traffic."),
    ("altered", "Altered details", "Someone changes a message or a payment."),
    ("keys", "Invalid signatures or keys", "Someone pretends to be the bank or the customer."),
    ("replay", "Replay attacks", "Someone sends a valid message a second time."),
    ("bruteforce", "Brute force", "Someone guesses passwords."),
    ("access", "Unauthorised transactions", "Someone goes beyond what they are allowed to do."),
    ("input", "Malformed input", "Someone sends values the bank should never accept."),
]


@dataclass
class Outcome:
    blocked: bool
    observed: str
    evidence: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class Attack:
    id: str
    group: str
    title: str
    attempt: str
    defence: str
    run: callable


ATTACKS: list[Attack] = []


def attack(group: str, title: str, attempt: str, defence: str):
    def register(function):
        ATTACKS.append(Attack(function.__name__, group, title, attempt, defence, function))
        return function
    return register


class Lab:
    """Creates throwaway customers on the real bank."""

    PASSWORD = "lab-only-password"

    def __init__(self, base_url: str):
        self.base_url = base_url

    def device(self, transport=None) -> BankClient:
        return BankClient(self.base_url, DeviceStore(None), transport)

    def connected(self) -> BankClient:
        client = self.device()
        client.connect()
        return client

    def customer(self, name: str) -> BankClient:
        client = self.connected()
        username = f"lab_{name}_{secrets.token_hex(4)}"
        client.register(username, self.PASSWORD, f"Lab {name.title()}")
        client.login(username, self.PASSWORD)
        return client

    def pair(self) -> tuple[BankClient, BankClient]:
        alice, bob = self.customer("alice"), self.customer("bob")
        alice.add_recipient(bob.account_number, "Lab Bob")
        return alice, bob


def short(text, length: int = 96) -> str:
    text = text if isinstance(text, str) else json.dumps(text)
    return text if len(text) <= length else text[:length] + "…"


def answer(response: httpx.Response) -> str:
    detail = BankClient._json(response).get("detail", "accepted")
    return f"HTTP {response.status_code}: {BankError(response.status_code, detail).message}"


def expect(status: int, send, evidence=()) -> Outcome:
    """`send` must be refused by the bank with exactly this status."""
    try:
        send()
    except BankError as error:
        return Outcome(error.status == status, f"HTTP {error.status}: {error.message}", list(evidence))
    return Outcome(False, "The bank ACCEPTED the request", list(evidence))


def control(passed: bool, text: str) -> tuple[str, str]:
    return "Control", f"{text}: {'accepted, as it should be' if passed else 'FAILED — the test setup is broken'}"


# ============================================================ eavesdropping

@attack("eavesdropping", "Read a balance from the network",
        "Capture the request and the response of a balance query and look for readable information.",
        "AES-256-GCM encryption of every message")
def read_traffic(lab):
    alice, _ = lab.pair()
    envelope = alice.envelope("/api/account/summary", {})
    response = alice.raw("POST", "/api/account/summary", envelope)
    plain = alice.open("/api/account/summary", alice.seq, response.json())
    wire = json.dumps(envelope) + response.text
    secrets_ = {"full name": plain["full_name"], "username": plain["username"],
                "account number": plain["account_number"], "balance": str(plain["balance_cents"])}
    found = [label for label, value in secrets_.items() if value in wire]
    return Outcome(not found and response.status_code == 200,
                   "Nothing readable in the captured traffic" if not found else f"Readable: {', '.join(found)}",
                   [("Customer sees", json.dumps(plain)), ("Attacker sees", short(response.text, 220))])


@attack("eavesdropping", "Decrypt with another session's key",
        "The attacker opens their own valid session and tries that key on the captured response.",
        "ECDH gives every session its own key")
def decrypt_other_key(lab):
    alice, _ = lab.pair()
    path = "/api/account/summary"
    response = alice.raw("POST", path, alice.envelope(path, {}))
    alice.open(path, alice.seq, response.json())  # control: the right key works
    eve = lab.connected()
    own_key = eve.key_fingerprint()
    eve.session_id = alice.session_id
    evidence = [("Customer's key fingerprint", alice.key_fingerprint()), ("Attacker's key fingerprint", own_key),
                control(True, "Decryption with the customer's key")]
    try:
        eve.open(path, alice.seq, response.json())
    except TrustError:
        return Outcome(True, "Decryption failed: the authentication tag does not match", evidence)
    return Outcome(False, "The attacker DECRYPTED the response", evidence)


@attack("eavesdropping", "Derive the session key from the public values",
        "The attacker saw both public keys and the session ID of the handshake, and combines them with a private key of their own.",
        "Elliptic-curve Diffie–Hellman: the secret needs one of the two private keys")
def derive_from_handshake(lab):
    alice = lab.connected()
    mine = crypto.new_key()
    guesses = [crypto.derive_session_key(mine, crypto.public_from_raw(b64d(alice.handshake_info[name])),
                                         alice.session_id)
               for name in ("Customer ephemeral public key", "Bank ephemeral public key")]
    return Outcome(alice.key not in guesses, "Neither derived key equals the session key" if alice.key not in guesses
                   else "The attacker DERIVED the key",
                   [("Seen on the network", short(alice.handshake_info["Bank ephemeral public key"])),
                    ("Session key fingerprint", alice.key_fingerprint())])


# ============================================================ altered details

@attack("altered", "Flip one bit of an encrypted request",
        "Change a single bit of the ciphertext on its way to the bank.",
        "AES-GCM authentication tag")
def flip_bit(lab):
    alice, _ = lab.pair()
    path = "/api/account/summary"
    good = alice.raw("POST", path, alice.envelope(path, {}))
    envelope = alice.envelope(path, {})
    ciphertext = bytearray(b64d(envelope["ciphertext"]))
    ciphertext[0] ^= 1
    altered = {**envelope, "ciphertext": b64e(bytes(ciphertext))}
    response = alice.raw("POST", path, altered)
    return Outcome(response.status_code == 400, answer(response), [
        control(good.status_code == 200, "Same request, unmodified"),
        ("Original", short(envelope["ciphertext"], 48)), ("Altered", short(altered["ciphertext"], 48))])


@attack("altered", "Alter the bank's response",
        "Change a single bit of the encrypted response on its way back to the customer.",
        "AES-GCM authentication tag, checked by the customer's device")
def alter_response(lab):
    alice, _ = lab.pair()
    path = "/api/account/summary"
    body = alice.raw("POST", path, alice.envelope(path, {})).json()
    alice.open(path, alice.seq, body)
    ciphertext = bytearray(b64d(body["ciphertext"]))
    ciphertext[-1] ^= 1
    try:
        alice.open(path, alice.seq, {**body, "ciphertext": b64e(bytes(ciphertext))})
    except TrustError as error:
        return Outcome(True, f"Refused by the device: {error}", [control(True, "Unmodified response")])
    return Outcome(False, "The device ACCEPTED the altered response")


@attack("altered", "Move an encrypted request to another endpoint",
        "Send an encrypted balance query to the notifications endpoint instead.",
        "The endpoint is part of the associated data (AAD)")
def move_endpoint(lab):
    alice, _ = lab.pair()
    envelope = alice.envelope("/api/account/summary", {})
    response = alice.raw("POST", "/api/notifications", envelope)
    return Outcome(response.status_code == 400, answer(response), [
        ("AAD used", f"request|{short(alice.session_id, 8)}|/api/account/summary"),
        ("AAD expected", f"request|{short(alice.session_id, 8)}|/api/notifications")])


@attack("altered", "Change the amount after signing",
        "Sign a payment of $1.00, then change it to $900.00 and keep the signature.",
        "ECDSA signature over the whole payment")
def alter_amount(lab):
    alice, bob = lab.pair()
    payment = alice.build_payment(bob.account_number, 100)
    signature = alice.sign_payment(payment)
    altered = {**payment, "amount_cents": 90000}
    outcome = expect(401, lambda: alice.send_payment(altered, signature, fresh=False),
                     [("Signed", "amount_cents = 100"), ("Sent", "amount_cents = 90000")])
    alice.send_payment(payment, signature)
    outcome.evidence.insert(0, control(True, "Same payment, unmodified"))
    return outcome


@attack("altered", "Redirect a signed payment",
        "Sign a payment to Bob, then replace the recipient with the attacker's account.",
        "ECDSA signature over the whole payment")
def alter_recipient(lab):
    alice, bob = lab.pair()
    mallory = lab.customer("mallory")
    alice.add_recipient(mallory.account_number, "Lab Mallory")
    payment = alice.build_payment(bob.account_number, 100)
    signature = alice.sign_payment(payment)
    return expect(401, lambda: alice.send_payment({**payment, "recipient_account": mallory.account_number},
                                                  signature, fresh=False),
                  [("Signed recipient", bob.account_number), ("Sent recipient", mallory.account_number)])


@attack("altered", "Forge a receipt",
        "Change the amount on a genuine receipt from the bank.",
        "Bank's ECDSA signature on every receipt")
def forge_receipt(lab):
    alice, bob = lab.pair()
    done = alice.transfer(bob.account_number, 100)
    fake = {**done["receipt"], "amount_cents": 99999}
    genuine = alice.check_bank_signature(done["receipt"], done["signature"])
    forged = alice.check_bank_signature(fake, done["signature"])
    return Outcome(genuine and not forged, "Signature check failed on the forged receipt" if not forged
                   else "The forged receipt was ACCEPTED",
                   [control(genuine, "Genuine receipt"), ("Forged", "amount_cents 100 → 99999")])


@attack("altered", "Forge a notification",
        "Change the new balance in a genuine credit notification.",
        "Bank's ECDSA signature on every notification")
def forge_notification(lab):
    alice, bob = lab.pair()
    alice.transfer(bob.account_number, 100)
    note = bob.notifications()[0]
    fake = {**note["notification"], "new_balance_cents": 99_999_999}
    forged = bob.check_bank_signature(fake, note["signature"])
    return Outcome(note["verified"] and not forged, "Signature check failed on the forged notification" if not forged
                   else "The forged notification was ACCEPTED", [control(note["verified"], "Genuine notification")])


# ============================================================ invalid signatures or keys

def _certificate(subject: str, public_key, issuer: str, issuer_key, is_ca: bool) -> x509.Certificate:
    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
            .public_key(public_key).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
            .sign(issuer_key, hashes.SHA256()))


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class ManInTheMiddle(httpx.BaseTransport):
    """Sits between the customer and the real bank and replaces some answers."""

    def __init__(self, replace: dict):
        self.replace, self.inner, self.used = replace, httpx.HTTPTransport(), []

    def handle_request(self, request):
        response = self.inner.handle_request(request)
        response.read()
        if request.url.path not in self.replace:
            return response
        self.used.append(request.url.path)
        body = self.replace[request.url.path](response.json())
        return httpx.Response(200, json=body, request=request)

    def close(self):
        self.inner.close()


def _man_in_the_middle(lab, replace: dict, evidence=()) -> Outcome:
    honest = lab.connected()  # the device already knows the real CA (it connected before)
    proxy = ManInTheMiddle(replace)
    victim = lab.device(transport=proxy)
    victim.store.pin_ca(_pem(honest.ca_cert))
    try:
        victim.connect()
    except TrustError as error:
        return Outcome(bool(proxy.used), f"Refused by the device: {error}",
                       [control(True, "Connection without the attacker"), *evidence])
    return Outcome(False, "The device TRUSTED the attacker", list(evidence))


@attack("keys", "Fake bank certificate",
        "A man in the middle replaces the bank's certificate with one signed by their own CA.",
        "The device checks that its trusted CA signed the certificate")
def fake_bank_certificate(lab):
    rogue_ca, rogue_bank = crypto.new_key(), crypto.new_key()
    fake = _certificate("Secure Digital Bank", rogue_bank.public_key(), "SDB Root Certificate Authority", rogue_ca, False)
    return _man_in_the_middle(lab, {"/api/pki/bank-certificate": lambda body: {**body, "certificate_pem": _pem(fake)}},
                              [("Fake subject", "CN=Secure Digital Bank"), ("Really signed by", "the attacker's own CA")])


@attack("keys", "Fake bank and fake CA certificate",
        "A man in the middle replaces both certificates with a consistent fake chain.",
        "The CA certificate is pinned on the device")
def fake_chain(lab):
    rogue_ca, rogue_bank = crypto.new_key(), crypto.new_key()
    ca = _certificate("SDB Root Certificate Authority", rogue_ca.public_key(), "SDB Root Certificate Authority", rogue_ca, True)
    bank = _certificate("Secure Digital Bank", rogue_bank.public_key(), "SDB Root Certificate Authority", rogue_ca, False)
    return _man_in_the_middle(lab, {
        "/api/pki/ca-certificate": lambda body: {**body, "certificate_pem": _pem(ca)},
        "/api/pki/bank-certificate": lambda body: {**body, "certificate_pem": _pem(bank)},
    }, [("Fake chain", "attacker CA → attacker bank, internally valid")])


@attack("keys", "Man in the middle on the key exchange",
        "Keep the real certificates but replace the bank's ephemeral public key with the attacker's.",
        "The bank signs the handshake transcript")
def replace_handshake_key(lab):
    mine = crypto.new_key()
    return _man_in_the_middle(lab, {"/api/session/handshake": lambda body: {
        **body, "server_public_key": b64e(crypto.public_raw(mine.public_key()))}},
        [("Replaced", "server_public_key"), ("Not replaceable", "the bank's signature over the original key")])


@attack("keys", "Sign a payment with another key",
        "The attacker signs a payment from Alice's account with their own private key.",
        "Signature checked with the key in Alice's certificate")
def wrong_signing_key(lab):
    alice, bob = lab.pair()
    payment = alice.build_payment(bob.account_number, 100)
    signature = b64e(crypto.sign(crypto.new_key(), canonical_json(payment)))
    return expect(401, lambda: alice.send_payment(payment, signature, fresh=False),
                  [("Signature", short(signature, 48))])


@attack("keys", "Send an unsigned payment", "Send the payment with an empty signature.",
        "A valid 64-byte ECDSA signature is mandatory")
def empty_signature(lab):
    alice, bob = lab.pair()
    return expect(401, lambda: alice.send_payment(alice.build_payment(bob.account_number, 100), "", fresh=False))


@attack("keys", "Invalid point in the handshake",
        "Send 65 bytes that are not a point on the P-256 curve as the public key (invalid-curve attack).",
        "The bank validates the point before using it")
def invalid_point(lab):
    response = lab.device().raw("POST", "/api/session/handshake",
                                {"client_public_key": b64e(b"\x04" + b"\x01" * 64)})
    return Outcome(response.status_code == 400, answer(response))


@attack("keys", "Register weak or foreign keys",
        "Register with an RSA key, a P-384 key and text that is not a key.",
        "Only EC P-256 public keys are accepted")
def wrong_key_type(lab):
    client = lab.connected()
    keys = {"RSA-2048": crypto.public_pem(rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()),
            "EC P-384": crypto.public_pem(ec.generate_private_key(ec.SECP384R1()).public_key()),
            "not a key": "hello"}
    results = []
    for label, pem in keys.items():
        outcome = expect(400, lambda pem=pem: client._secure("Register", "/api/auth/register", {
            "username": f"lab_{secrets.token_hex(4)}", "password": lab.PASSWORD, "full_name": "Lab",
            "public_key_pem": pem}))
        results.append((label, outcome))
    return Outcome(all(o.blocked for _, o in results), results[0][1].observed,
                   [(label, o.observed) for label, o in results])


# ============================================================ replay

@attack("replay", "Replay an encrypted message",
        "Record a valid encrypted request and send exactly the same bytes again.",
        "Sequence number must increase in each session")
def replay_envelope(lab):
    alice, _ = lab.pair()
    path = "/api/account/summary"
    envelope = alice.envelope(path, {})
    first = alice.raw("POST", path, envelope)
    second = alice.raw("POST", path, envelope)
    return Outcome(first.status_code == 200 and second.status_code == 409, answer(second),
                   [control(first.status_code == 200, "First time"), ("Second time", answer(second))])


@attack("replay", "Replay a signed payment",
        "Send the same signed payment again, in a new encrypted message with a new sequence number.",
        "Payment ID and random value are checked against stored records")
def replay_payment(lab):
    alice, bob = lab.pair()
    done = alice.transfer(bob.account_number, 500)
    outcome = expect(409, lambda: alice.send_payment(done["payment"], done["payment_signature"], fresh=False),
                     [control(True, "First time")])
    balance = alice.summary()["balance_cents"]
    outcome.evidence.append(("Balance", f"charged once: {balance} cents (100000 − 500)"))
    outcome.blocked = outcome.blocked and balance == 99500
    return outcome


@attack("replay", "Reuse a random value",
        "Make a new payment with a new ID, correctly signed, but with the random value of an earlier one.",
        "The random value is also unique in the database")
def reuse_nonce(lab):
    alice, bob = lab.pair()
    done = alice.transfer(bob.account_number, 100)
    payment = alice.build_payment(bob.account_number, 100, nonce=done["payment"]["nonce"])
    return expect(409, lambda: alice.send_payment(payment, alice.sign_payment(payment)),
                  [("Reused nonce", payment["nonce"])])


@attack("replay", "Use an old payment", "Send a correctly signed payment with a timestamp six minutes ago.",
        "Timestamps must be within ±5 minutes")
def old_timestamp(lab):
    alice, bob = lab.pair()
    payment = alice.build_payment(bob.account_number, 100, timestamp=int(time.time()) - 360)
    return expect(400, lambda: alice.send_payment(payment, alice.sign_payment(payment)),
                  [("Age", "360 seconds")])


@attack("replay", "Post-date a payment", "Send a correctly signed payment with a timestamp six minutes ahead.",
        "Timestamps must be within ±5 minutes")
def future_timestamp(lab):
    alice, bob = lab.pair()
    payment = alice.build_payment(bob.account_number, 100, timestamp=int(time.time()) + 360)
    return expect(400, lambda: alice.send_payment(payment, alice.sign_payment(payment)))


# ============================================================ brute force

@attack("bruteforce", "Guess a password",
        "Try five wrong passwords, then the correct one.",
        "Salted scrypt hashes and a 15-minute lock after 5 failures")
def guess_password(lab):
    victim = lab.connected()
    username = f"lab_victim_{secrets.token_hex(4)}"
    victim.register(username, lab.PASSWORD, "Lab Victim")
    victim.login(username, lab.PASSWORD)  # control: the password works before the attack
    attacker, evidence = lab.connected(), [control(True, "Correct password before the attack")]
    for attempt in range(1, 6):
        try:
            attacker.login(username, f"wrong-guess-{attempt}")
            return Outcome(False, "A wrong password was ACCEPTED")
        except BankError as error:
            evidence.append((f"Guess {attempt}", f"HTTP {error.status}: {error.message}"))
    outcome = expect(429, lambda: attacker.login(username, lab.PASSWORD))
    evidence.append(("Correct password now", outcome.observed))
    return Outcome(outcome.blocked, outcome.observed, evidence)


@attack("bruteforce", "Find out which usernames exist",
        "Compare the answer for an unknown user with the answer for a wrong password.",
        "Same message and same scrypt work in both cases")
def find_usernames(lab):
    client = lab.connected()
    username = f"lab_known_{secrets.token_hex(4)}"
    client.register(username, lab.PASSWORD, "Lab Known")
    answers = {}
    for label, name in (("Known user", username), ("Unknown user", f"lab_{secrets.token_hex(6)}")):
        try:
            client.login(name, "wrong-password")
            answers[label] = "accepted"
        except BankError as error:
            answers[label] = f"HTTP {error.status}: {error.message}"
    same = len(set(answers.values())) == 1 and "accepted" not in answers.values()
    return Outcome(same, "Both answers are identical" if same else "The answers DIFFER", list(answers.items()))


# ============================================================ unauthorised transactions

@attack("access", "Use an invented session", "Call a protected endpoint with a made-up session ID.",
        "Sessions only exist after a handshake")
def invented_session(lab):
    response = lab.device().raw("POST", "/api/account/summary", {
        "session_id": secrets.token_urlsafe(24), "nonce": b64e(secrets.token_bytes(12)),
        "ciphertext": b64e(secrets.token_bytes(40))})
    return Outcome(response.status_code == 401, answer(response))


@attack("access", "Skip the login", "Open a secure channel and ask for a balance without logging in.",
        "Protected endpoints require a login on the session")
def skip_login(lab):
    return expect(401, lab.connected().summary)


@attack("access", "Use a session after logout", "Record the session, log out, then send a correctly encrypted request.",
        "Logout destroys the session key at the bank")
def after_logout(lab):
    alice, _ = lab.pair()
    session_id, key, seq = alice.session_id, alice.key, alice.seq
    alice.logout()
    alice.session_id, alice.key, alice.seq, alice.expires_at = session_id, key, seq + 5, time.time() + 60
    return expect(401, alice.summary, [("Session", short(session_id, 12))])


@attack("access", "Send from someone else's account",
        "Alice signs a payment that takes money out of Bob's account.",
        "The sender account must belong to the logged-in customer")
def foreign_account(lab):
    alice, bob = lab.pair()
    payment = alice.build_payment(bob.account_number, 100, sender_account=bob.account_number)
    return expect(403, lambda: alice.send_payment(payment, alice.sign_payment(payment)),
                  [("Alice's account", alice.account_number), ("Sender in payment", bob.account_number)])


@attack("access", "Pay an unknown recipient", "Send money to an account that is not in the saved recipients.",
        "Transfers only go to known recipients")
def unknown_recipient(lab):
    alice, carol = lab.customer("alice"), lab.customer("carol")
    payment = alice.build_payment(carol.account_number, 100)
    return expect(403, lambda: alice.send_payment(payment, alice.sign_payment(payment)))


@attack("access", "Spend more than the balance", "Send $5,000.00 from an account holding $1,000.00.",
        "Funds are checked inside one database transaction")
def overspend(lab):
    alice, bob = lab.pair()
    payment = alice.build_payment(bob.account_number, 500_000)
    outcome = expect(400, lambda: alice.send_payment(payment, alice.sign_payment(payment)))
    balances = alice.summary()["balance_cents"], bob.summary()["balance_cents"]
    outcome.evidence.append(("Balances afterwards", f"Alice {balances[0]}, Bob {balances[1]} cents (unchanged)"))
    outcome.blocked = outcome.blocked and balances == (100_000, 100_000)
    return outcome


@attack("access", "Remove another customer's recipient", "Bob asks the bank to delete a recipient saved by Alice.",
        "Recipients belong to one customer")
def foreign_recipient(lab):
    alice, bob = lab.pair()
    recipient = alice.recipients()[0]
    outcome = expect(404, lambda: bob.remove_recipient(recipient["id"]))
    still_there = any(r["id"] == recipient["id"] for r in alice.recipients())
    outcome.evidence.append(("Alice's recipient", "still saved" if still_there else "DELETED"))
    outcome.blocked = outcome.blocked and still_there
    return outcome


# ============================================================ malformed input

@attack("input", "Take over a username", "Register a username that already exists, with the attacker's own key.",
        "Usernames are unique; the first certificate stays valid")
def take_username(lab):
    alice = lab.customer("alice")
    return expect(409, lambda: lab.connected().register(alice.username, "another-password", "Mallory"))


@attack("input", "Read a password from an error message",
        "Send an invalid registration and look for the password in the error.",
        "Validation errors never repeat submitted values")
def echo_password(lab):
    client, password = lab.connected(), "zq9secret"  # 9 characters: too short to be accepted
    try:
        client.register("x", password, "")
    except BankError as error:
        leaked = password in json.dumps(error.detail)
        return Outcome(error.status == 422 and not leaked, f"HTTP {error.status}: {short(error.message, 110)}",
                       [("Password in the error", "yes" if leaked else "no")])
    return Outcome(False, "The bank ACCEPTED the registration")


@attack("input", "Negative amount", "Sign a payment of −$100.00 to pull money out of the recipient's account.",
        "Amounts must be positive")
def negative_amount(lab):
    alice, bob = lab.pair()
    payment = alice.build_payment(bob.account_number, -10_000)
    return expect(422, lambda: alice.send_payment(payment, alice.sign_payment(payment)))


@attack("input", "Amount above the limit", "Sign a payment of $10,000.01.", "Limit of $10,000.00 per transfer")
def above_limit(lab):
    alice, bob = lab.pair()
    payment = alice.build_payment(bob.account_number, 1_000_001)
    return expect(422, lambda: alice.send_payment(payment, alice.sign_payment(payment)))


@attack("input", "Predictable random value", "Use 12 bytes instead of at least 16 as the random value.",
        "Minimum size for the random value")
def short_nonce(lab):
    alice, bob = lab.pair()
    payment = alice.build_payment(bob.account_number, 100, nonce=b64e(secrets.token_bytes(12)))
    return expect(422, lambda: alice.send_payment(payment, alice.sign_payment(payment)))


@attack("input", "Add hidden fields", "Add an extra field to a signed payment.", "Unknown fields are refused")
def extra_field(lab):
    alice, bob = lab.pair()
    payment = alice.build_payment(bob.account_number, 100, admin=True)
    return expect(422, lambda: alice.send_payment(payment, alice.sign_payment(payment)))


@attack("input", "Invalid recipients", "Save your own account, an unknown account, and the same account twice.",
        "Each case is refused")
def invalid_recipients(lab):
    alice, bob = lab.pair()
    unknown = f"{(int(bob.account_number) + 1) % 10**10:010d}"
    results = [("Own account", expect(400, lambda: alice.add_recipient(alice.account_number, "Me"))),
               ("Unknown account", expect(404, lambda: alice.add_recipient(unknown, "Nobody"))),
               ("Saved twice", expect(409, lambda: alice.add_recipient(bob.account_number, "Bob again")))]
    return Outcome(all(o.blocked for _, o in results), "All three refused" if all(o.blocked for _, o in results)
                   else "At least one was not refused as expected", [(label, o.observed) for label, o in results])


def run(attack_: Attack, lab: Lab) -> Outcome:
    try:
        return attack_.run(lab)
    except (BankError, TrustError) as error:
        # The preparation itself failed: report it, never count it as "blocked".
        return Outcome(False, f"The experiment could not be prepared: {error}")
