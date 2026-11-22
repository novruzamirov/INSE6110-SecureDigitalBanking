import sqlite3

from app import config
from app.crypto import b64d, b64e, canonical_json, sign


# ------------------------------------------------------------ main scenario

def test_alice_sends_100_to_bob(alice_bob):
    alice, a_acc, bob, b_acc = alice_bob

    status, summary = alice.call("/api/account/summary")
    assert status == 200 and summary["balance_cents"] == 100000 and summary["full_name"] == "Alice"

    status, result = alice.call("/api/transfers", alice.build_payment(a_acc, b_acc, 10000))
    assert status == 200
    assert result["balance_cents"] == 90000
    assert alice.verify_bank_signature(result["receipt"], result["signature"])

    status, notes = bob.call("/api/notifications")
    note = notes["notifications"][0]
    assert note["notification"]["amount_cents"] == 10000 and note["notification"]["new_balance_cents"] == 110000
    assert bob.verify_bank_signature(note["notification"], note["signature"])

    _, history = alice.call("/api/account/transactions")
    assert history["transactions"][0]["direction"] == "sent"
    _, history = bob.call("/api/account/transactions")
    assert history["transactions"][0]["direction"] == "received"


# ------------------------------------------------------------ secure channel

def test_protected_endpoints_require_secure_session(http):
    r = http.post("/api/account/summary", json={"session_id": "fake", "nonce": "AA==", "ciphertext": "AA=="})
    assert r.status_code == 401


def test_tampered_ciphertext_rejected(alice_bob):
    alice, *_ = alice_bob
    env = alice.envelope("/api/account/summary", {})
    ct = bytearray(b64d(env["ciphertext"]))
    ct[0] ^= 1
    env["ciphertext"] = b64e(bytes(ct))
    assert alice.http.post("/api/account/summary", json=env).status_code == 400


def test_envelope_replay_rejected(alice_bob):
    alice, *_ = alice_bob
    env = alice.envelope("/api/account/summary", {})
    assert alice.http.post("/api/account/summary", json=env).status_code == 200
    assert alice.http.post("/api/account/summary", json=env).status_code == 409


def test_envelope_bound_to_endpoint(alice_bob):
    alice, *_ = alice_bob
    env = alice.envelope("/api/account/summary", {})
    assert alice.http.post("/api/notifications", json=env).status_code == 400


def test_eavesdropper_cannot_read_response(alice_bob, new_client):
    alice, *_ = alice_bob
    r = alice.http.post("/api/account/summary", json=alice.envelope("/api/account/summary", {}))
    assert b"balance" not in r.content and b"Alice" not in r.content
    eve = new_client()  # different session key
    eve.session_id, eve.seq = alice.session_id, alice.seq
    try:
        eve.decrypt("/api/account/summary", r.json())
        assert False, "decryption with the wrong key must fail"
    except Exception:
        pass


def test_logout_destroys_session(alice_bob):
    alice, *_ = alice_bob
    assert alice.call("/api/auth/logout")[0] == 200
    assert alice.call("/api/account/summary")[0] == 401


# ------------------------------------------------------------ transfers

def test_transfer_replay_rejected(alice_bob):
    alice, a_acc, _, b_acc = alice_bob
    request = alice.build_payment(a_acc, b_acc, 500)
    assert alice.call("/api/transfers", request)[0] == 200
    assert alice.call("/api/transfers", request)[0] == 409  # same signed payment in a fresh envelope


def test_altered_amount_rejected(alice_bob):
    alice, a_acc, _, b_acc = alice_bob
    request = alice.build_payment(a_acc, b_acc, 100)
    request["payment"]["amount_cents"] = 90000
    assert alice.call("/api/transfers", request)[0] == 401


def test_signature_with_wrong_key_rejected(alice_bob, new_client):
    alice, a_acc, _, b_acc = alice_bob
    request = alice.build_payment(a_acc, b_acc, 100)
    mallory = new_client()
    request["signature"] = b64e(sign(mallory.signing_key, canonical_json(request["payment"])))
    assert alice.call("/api/transfers", request)[0] == 401


def test_stale_timestamp_rejected(alice_bob):
    alice, a_acc, _, b_acc = alice_bob
    import time
    request = alice.build_payment(a_acc, b_acc, 100, timestamp=int(time.time()) - config.PAYMENT_MAX_AGE_SECONDS - 60)
    assert alice.call("/api/transfers", request)[0] == 400


def test_cannot_send_from_someone_elses_account(alice_bob):
    alice, a_acc, bob, b_acc = alice_bob
    bob.call("/api/recipients/add", {"account_number": a_acc, "nickname": "Alice"})
    # Alice signs a payment that takes money out of Bob's account
    assert alice.call("/api/transfers", alice.build_payment(b_acc, a_acc, 100))[0] == 403


def test_unknown_recipient_rejected(alice_bob, new_client):
    alice, a_acc, *_ = alice_bob
    carol = new_client()
    _, c = carol.register("carol_" + a_acc)
    assert alice.call("/api/transfers", alice.build_payment(a_acc, c["account_number"], 100))[0] == 403


def test_insufficient_funds(alice_bob):
    alice, a_acc, _, b_acc = alice_bob
    status, body = alice.call("/api/transfers", alice.build_payment(a_acc, b_acc, config.MAX_TRANSFER_CENTS))
    assert status == 400 and body["detail"] == "Insufficient funds"


def test_requires_login(new_client):
    c = new_client()
    assert c.call("/api/account/summary")[0] == 401


# ------------------------------------------------------------ auth / storage

def test_bruteforce_lockout(new_client):
    c = new_client()
    c.register("victim_user")
    for _ in range(config.MAX_FAILED_LOGINS):
        assert c.login("victim_user", "wrong-password!")[0] == 401
    assert c.login("victim_user")[0] == 429  # locked even with the right password


def test_data_encrypted_at_rest(alice_bob):
    alice, a_acc, *_ = alice_bob
    conn = sqlite3.connect(config.DB_PATH)
    row = conn.execute("SELECT balance_enc FROM accounts WHERE account_number = ?", (a_acc,)).fetchone()
    user = conn.execute("SELECT password_hash, full_name_enc FROM users u JOIN accounts a ON a.user_id = u.id "
                        "WHERE a.account_number = ?", (a_acc,)).fetchone()
    conn.close()
    assert "100000" not in row[0] and "Alice" not in user[1]
    assert user[0].startswith("scrypt$") and "correct-horse" not in user[0]


def test_swapped_ciphertext_detected(alice_bob):
    """Copying another account's encrypted balance into your row must not work (AAD binding)."""
    alice, a_acc, bob, b_acc = alice_bob
    conn = sqlite3.connect(config.DB_PATH)
    b_enc = conn.execute("SELECT balance_enc FROM accounts WHERE account_number = ?", (b_acc,)).fetchone()[0]
    from app.bank import read_balance
    conn.execute("UPDATE accounts SET balance_enc = ? WHERE account_number = ?", (b_enc, a_acc))
    conn.row_factory = sqlite3.Row
    try:
        read_balance(conn, a_acc)
        assert False, "swapped ciphertext must not decrypt"
    except Exception:
        pass
    finally:
        conn.close()


def test_validation_errors_do_not_echo_password(new_client):
    c = new_client()
    status, body = c.call("/api/auth/register", {"username": "x", "password": "short-secret", "full_name": "",
                                                  "public_key_pem": ""})
    assert status == 422 and "short-secret" not in str(body)
