import json
import os
import secrets

import pytest

from securebank.lab import attacks, functions
from securebank.views import parse_amount


def name(prefix):
    return f"{prefix}_{secrets.token_hex(4)}"


@pytest.fixture
def two_customers(browser):
    """Alice on device A, Bob on device B; Bob is saved as Alice's recipient."""
    browser.sign_up("a", name("alice"), "Alice Tremblay")
    browser.sign_up("b", name("bob"), "Bob Gagnon")
    bob = browser.account("b")
    browser.post("/a/recipients", account_number=bob, nickname="My friend Bob")
    return browser, browser.account("a"), bob


# ------------------------------------------------------------ the scenario of the proposal

def test_customer_a_sends_100_to_customer_b(two_customers):
    browser, _, bob = two_customers
    assert "$1,000.00" in browser.get("/a/dashboard").text
    page = browser.post("/a/transfer", recipient=bob, amount="100.00").text
    assert "Transfer completed" in page and "Bank signature verified" in page and "Matches the signed request" in page
    assert "$900.00" in browser.get("/a/dashboard").text
    page = browser.get("/b/notifications").text
    assert "$100.00 received" in page and "Signed by the bank" in page and "$1,100.00" in page
    assert "−$100.00" in browser.get("/a/transactions").text and "+$100.00" in browser.get("/b/transactions").text


def test_recipients_can_be_added_and_removed(two_customers):
    browser, _, bob = two_customers
    page = browser.get("/a/recipients").text
    assert "My friend Bob" in page
    recipient_id = page.split('name="recipient_id" value="')[1].split('"')[0]
    assert "Recipient removed" in browser.post("/a/recipients/remove", recipient_id=recipient_id).text
    assert "No recipients yet" in browser.get("/a/recipients").text
    assert "Account not found" in browser.post("/a/recipients", account_number="0000000000", nickname="Nobody").text


def test_logout_and_login_again(two_customers, app):
    browser, _, bob = two_customers
    bank = next(c for (_, d), c in app.extensions["clients"]._clients.items() if d == "a")
    username = bank.username
    assert "session key was destroyed" in browser.post("/a/logout").text
    assert bank.key is None and bank.signing_key is None
    assert "Open a secure channel" in browser.get("/a/dashboard").text
    browser.post("/a/connect")
    assert "Login refused" in browser.post("/a/login", username=username, password="wrong-password").text
    assert "Available balance" in browser.post("/a/login", username=username, password="correct-horse-battery").text
    assert "Transfer completed" in browser.post("/a/transfer", recipient=bob, amount="1").text  # key was unlocked again


def test_every_page_opens(two_customers):
    browser, _, bob = two_customers
    browser.post("/a/transfer", recipient=bob, amount="5")
    for path in ("/", "/a/", "/a/connect", "/a/dashboard", "/a/transfer", "/a/recipients", "/a/transactions",
                 "/a/notifications", "/a/identity", "/a/receipt", "/a/protocol", "/b/dashboard",
                 "/lab/attacks", "/lab/functions", "/lab/storage", "/lab/coverage"):
        assert browser.get(path).status_code == 200, path
    assert browser.get("/c/dashboard").status_code == 404


# ------------------------------------------------------------ protections of the interface itself

def test_forms_without_token_are_refused(two_customers):
    browser, _, bob = two_customers
    assert browser.client.post("/a/transfer", data={"recipient": bob, "amount": "1"}).status_code == 400
    assert "$1,000.00" in browser.get("/a/dashboard").text


def test_another_browser_does_not_share_the_session(two_customers, app):
    from conftest import Browser
    assert "Open a secure channel" in Browser(app).get("/a/dashboard").text


def test_unknown_host_names_are_refused(browser):
    assert browser.client.get("/", headers={"Host": "evil.example"}).status_code == 400


def test_private_key_is_encrypted_and_password_never_logged(two_customers, app):
    files = list((app.config["DATA_DIR"] / "device-a" / "keys").glob("*.pem"))
    assert len(files) == 1 and files[0].read_text().startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    if os.name != "nt":
        assert files[0].stat().st_mode & 0o077 == 0  # only the owner can read it
    for client in app.extensions["clients"]._clients.values():
        for call in client.log:
            assert "correct-horse-battery" not in json.dumps([call.sent_plain, call.sent_wire, call.got_plain])


def test_account_cannot_pay_from_a_device_without_its_key(two_customers, app):
    browser, _, _ = two_customers
    alice = next(c for (_, d), c in app.extensions["clients"]._clients.items() if d == "a").username
    browser.post("/b/logout")
    browser.post("/b/connect")
    page = browser.post("/b/login", username=alice, password="correct-horse-battery").text
    assert "private key is not on this device" in page
    assert "payments cannot be signed here" in browser.get("/b/transfer").text


def test_changed_ca_is_refused(two_customers, app):
    browser, *_ = two_customers
    with functions.sandbox():
        pki = functions.backend("pki")
        pem = pki.cert_to_pem(pki.init_keystore().ca_cert)
    (app.config["DATA_DIR"] / "device-a" / "trusted_ca.pem").write_text(pem)
    assert "pinned fingerprint differs" in browser.post("/a/connect").text
    browser.post("/a/trust/reset")
    assert "Bank verified" in browser.post("/a/connect").text


def test_user_input_is_escaped(browser):
    page = browser.sign_up("a", name("eve"), "<script>alert(1)</script>").text
    assert "<script>" not in page and "&lt;script&gt;" in page


def test_backend_offline():
    from conftest import Browser
    from securebank import create_app
    browser = Browser(create_app(TESTING=True, BANK_API_URL="http://127.0.0.1:9"))
    assert "offline" in browser.get("/").text
    assert "not reachable" in browser.post("/a/connect").text


@pytest.mark.parametrize("text, cents", [("100", 10000), ("100.5", 10050), ("1,000.00", 100000), ("$0.01", 1), ("0.29", 29)])
def test_amounts(text, cents):
    assert parse_amount(text) == cents


@pytest.mark.parametrize("text", ["", "abc", "0", "-5", "1.001", "NaN", "Infinity", "1e-9"])
def test_invalid_amounts(text):
    with pytest.raises(ValueError):
        parse_amount(text)


# ------------------------------------------------------------ demonstrations

@pytest.mark.parametrize("attack", attacks.ATTACKS, ids=lambda a: a.id)
def test_attack_is_blocked(attack, bank):
    outcome = attacks.run(attack, attacks.Lab(bank[0]))
    assert outcome.blocked, (outcome.observed, outcome.evidence)


def test_attacks_on_the_last_payment(two_customers):
    browser, _, bob = two_customers
    browser.post("/a/transfer", recipient=bob, amount="100")
    page = browser.post("/a/receipt/attack", kind="replay").text
    assert "replay detected" in page and "balance did not change" in page
    page = browser.post("/a/receipt/attack", kind="alter").text
    assert "Invalid payment signature" in page and "balance did not change" in page
    assert "Forged receipt detected" in browser.post("/a/receipt/attack", kind="forge").text


def test_backend_functions_all_pass():
    failed = [(d.title, d.error, [t for t, ok in d.checks if not ok]) for d in functions.run_all() if not d.passed]
    assert not failed


def test_everything_in_the_backend_is_used(browser):
    assert not [row["name"] for row in functions.coverage() if not row["where"]]
    page = browser.get("/lab/coverage").text
    assert "not used yet" not in page and "14 of 14" in page


def test_stored_data_is_unreadable(two_customers):
    browser, _, _ = two_customers
    page = browser.get("/lab/storage").text
    assert page.count("not found, encrypted") >= 3  # two names and a nickname
    assert "BEGIN ENCRYPTED PRIVATE KEY" in page
