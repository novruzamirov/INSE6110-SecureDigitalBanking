"""Banking pages. URLs start with the device: /a/... is Customer A, /b/... is Customer B."""

from decimal import Decimal, InvalidOperation
from functools import wraps

from flask import (Blueprint, abort, current_app, flash, g, redirect, render_template, request, session,
                   url_for)

from . import DEVICES
from .client import BankClient, BankError, BankUnreachable, TrustError, trust
from .client.device import DeviceStore

home = Blueprint("home", __name__)
device = Blueprint("device", __name__, url_prefix="/<device_id>")


# ------------------------------------------------------------ helpers

@home.get("/")
def index():
    probe = BankClient(current_app.config["BANK_API_URL"], DeviceStore(None))
    try:
        bank_online = probe.health().get("status") == "ok"
    except (BankUnreachable, BankError):
        bank_online = False
    registry = current_app.extensions["clients"]
    states = {d: registry.get(session["browser"], d) for d in DEVICES}
    return render_template("home.html", bank_online=bank_online, states=states,
                           bank_url=current_app.config["BANK_API_URL"])


@device.url_value_preprocessor
def pick_device(_endpoint, values):
    g.device = DEVICES.get(values.pop("device_id", None))


@device.url_defaults
def keep_device(_endpoint, values):
    if getattr(g, "device", None):
        values.setdefault("device_id", g.device["id"])


@device.before_request
def load_client():
    if g.device is None:
        abort(404)
    g.bank = current_app.extensions["clients"].get(session["browser"], g.device["id"])


def page(template: str, **context):
    """Render a page with the calls made since the previous page ("Behind the scenes")."""
    with g.bank.lock:
        recent = [c for c in g.bank.log if c.id > g.bank.last_shown]
        if g.bank.log:
            g.bank.last_shown = g.bank.log[-1].id
    return render_template(template, device=g.device, bank=g.bank, recent=recent, **context)


def go(endpoint: str):
    return redirect(url_for(f"device.{endpoint}"))


def needs_channel(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.bank.connected:
            flash("Open a secure channel with the bank first.", "info")
            return go("connect")
        return view(*args, **kwargs)
    return wrapped


def needs_login(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.bank.connected:
            flash("Open a secure channel with the bank first.", "info")
            return go("connect")
        if not g.bank.logged_in:
            flash("Please log in.", "info")
            return go("login")
        try:
            return view(*args, **kwargs)
        except BankError as error:
            if error.session_lost:
                flash("The secure session ended. Open a new secure channel.", "info")
                return go("connect")
            flash(f"The bank refused the request: {error.message} (HTTP {error.status})", "error")
            return go("dashboard") if request.method == "POST" else page("refused.html", error=error)
        except TrustError as error:
            flash(f"Blocked by this device: {error}", "error")
            return go("dashboard") if request.method == "POST" else page("refused.html", error=error)
    return wrapped


def parse_amount(text: str) -> int:
    """'100', '100.5' or '1,000.00' -> cents. Decimal arithmetic, never floats."""
    try:
        amount = Decimal(text.strip().replace(",", "").lstrip("$"))
    except InvalidOperation:
        raise ValueError("Enter an amount such as 100.00") from None
    if not amount.is_finite() or amount <= 0:
        raise ValueError("The amount must be greater than zero")
    cents = amount * 100
    if cents != cents.to_integral_value():
        raise ValueError("Use at most two decimals")
    return int(cents)


# ------------------------------------------------------------ 1. secure channel

@device.get("/")
def start():
    return go("dashboard" if g.bank.logged_in else "login" if g.bank.connected else "connect")


@device.route("/connect", methods=["GET", "POST"])
def connect():
    if request.method == "POST":
        try:
            g.bank.connect()
            flash("Bank verified. The channel is now encrypted.", "ok")
        except TrustError as error:
            flash(f"Connection refused by this device: {error}", "error")
        except BankError as error:
            flash(f"The bank refused the handshake: {error.message} (HTTP {error.status})", "error")
        return go("connect")
    pinned = g.bank.store.pinned_ca()
    return page("connect.html",
                pinned=trust.describe(pinned) if pinned else None,
                ca=trust.describe(g.bank.ca_cert) if g.bank.ca_cert else None,
                bank_cert=trust.describe(g.bank.bank_cert) if g.bank.bank_cert else None)


@device.post("/trust/reset")
def reset_trust():
    """Only needed when the simulated bank is reinstalled with a new CA."""
    g.bank.reset()
    g.bank.store.forget_ca()
    g.bank.ca_cert = g.bank.bank_cert = None
    flash("Trust anchor removed. The next connection pins the CA again: compare its fingerprint.", "info")
    return go("connect")


# ------------------------------------------------------------ 2. registration and login

@device.route("/register", methods=["GET", "POST"])
@needs_channel
def register():
    if request.method == "POST":
        form = request.form
        if form.get("password", "") != form.get("password2", ""):
            flash("The two passwords are different.", "error")
            return page("register.html", form=form)
        try:
            result = g.bank.register(form.get("username", "").strip(), form.get("password", ""),
                                     form.get("full_name", "").strip())
        except BankError as error:
            if error.session_lost:
                return go("connect")
            flash(f"Registration refused: {error.message} (HTTP {error.status})", "error")
            return page("register.html", form=form)
        except TrustError as error:
            flash(f"Blocked by this device: {error}", "error")
            return page("register.html", form=form)
        flash(f"Account {result['account_number']} created. You can now log in.", "ok")
        return go("login")
    return page("register.html", form={})


@device.route("/login", methods=["GET", "POST"])
@needs_channel
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        try:
            g.bank.login(username, request.form.get("password", ""))
        except BankError as error:
            if error.session_lost:
                return go("connect")
            flash(f"Login refused: {error.message} (HTTP {error.status})", "error")
            return page("login.html", username=username)
        except TrustError as error:
            flash(f"Blocked by this device: {error}", "error")
            return page("login.html", username=username)
        if g.bank.signing_key is None:
            flash("Your private key is not on this device: you can look, but not send money.", "info")
        return go("dashboard")
    return page("login.html", username="")


@device.post("/logout")
@needs_login
def logout():
    g.bank.logout()
    flash("Logged out. The session key was destroyed on both sides.", "ok")
    return go("connect")


# ------------------------------------------------------------ 3. account

@device.get("/dashboard")
@needs_login
def dashboard():
    return page("dashboard.html", summary=g.bank.summary(), transactions=g.bank.transactions()[:5],
                names=nicknames())


def nicknames() -> dict:
    return {r["account_number"]: r["nickname"] for r in g.bank.recipients()}


@device.get("/transactions")
@needs_login
def transactions():
    return page("transactions.html", transactions=g.bank.transactions(), names=nicknames())


@device.get("/notifications")
@needs_login
def notifications():
    return page("notifications.html", notifications=g.bank.notifications())


@device.route("/recipients", methods=["GET", "POST"])
@needs_login
def recipients():
    if request.method == "POST":
        try:
            added = g.bank.add_recipient(request.form.get("account_number", "").replace(" ", ""),
                                         request.form.get("nickname", "").strip())
            flash(f"{added['nickname']} was added to your recipients.", "ok")
        except BankError as error:
            if error.session_lost:
                raise
            flash(f"Not added: {error.message} (HTTP {error.status})", "error")
        return go("recipients")
    return page("recipients.html", recipients=g.bank.recipients())


@device.post("/recipients/remove")
@needs_login
def remove_recipient():
    try:
        recipient_id = int(request.form.get("recipient_id", ""))
    except ValueError:
        abort(400, "Unknown recipient")
    try:
        g.bank.remove_recipient(recipient_id)
        flash("Recipient removed.", "ok")
    except BankError as error:
        if error.session_lost:
            raise
        flash(f"Not removed: {error.message} (HTTP {error.status})", "error")
    return go("recipients")


# ------------------------------------------------------------ 4. payments

@device.route("/transfer", methods=["GET", "POST"])
@needs_login
def transfer():
    if request.method == "POST":
        try:
            g.bank.transfer(request.form.get("recipient", ""), parse_amount(request.form.get("amount", "")))
            return go("receipt")
        except ValueError as error:
            flash(str(error), "error")
        except TrustError as error:
            flash(f"Blocked by this device: {error}", "error")
        except BankError as error:
            if error.session_lost:
                raise
            flash(f"Transfer refused: {error.message} (HTTP {error.status})", "error")
    return page("transfer.html", recipients=g.bank.recipients(), summary=g.bank.summary(), form=request.form)


@device.get("/receipt")
@needs_login
def receipt():
    if not g.bank.last_transfer:
        return go("transfer")
    return page("receipt.html", transfer=g.bank.last_transfer)


@device.post("/receipt/attack")
@needs_login
def attack_receipt():
    """Try to abuse the payment that was just made."""
    done = g.bank.last_transfer
    if not done:
        return go("transfer")
    payment, signature = dict(done["payment"]), done["payment_signature"]
    kind = request.form.get("kind")
    before = g.bank.summary()["balance_cents"]
    try:
        if kind == "replay":
            g.bank.send_payment(payment, signature, "Attack: replay this payment", fresh=False)
        elif kind == "alter":
            payment["amount_cents"] += 5000
            g.bank.send_payment(payment, signature, "Attack: change the amount", fresh=False)
        elif kind == "forge":
            fake = {**done["receipt"], "amount_cents": done["receipt"]["amount_cents"] + 5000}
            if not g.bank.check_bank_signature(fake, done["signature"]):
                flash("Forged receipt detected: the bank's signature does not match the changed amount.", "ok")
                return go("receipt")
        else:
            abort(400, "Unknown experiment")
        flash("The attack was ACCEPTED. This is a security problem.", "error")
    except BankError as error:
        if error.session_lost:
            raise
        after = g.bank.summary()["balance_cents"]
        unchanged = "Your balance did not change." if before == after else "WARNING: your balance changed!"
        flash(f"Attack blocked: {error.message} (HTTP {error.status}). {unchanged}", "ok")
    except TrustError as error:
        flash(f"Attack blocked by this device: {error}", "ok")
    return go("receipt")


# ------------------------------------------------------------ keys and protocol

@device.get("/identity")
@needs_login
def identity():
    path = g.bank.store.key_path(g.bank.username)
    stored = path.read_text().splitlines()[0] if path and path.exists() else None
    return page("identity.html", certificate=trust.describe(g.bank.certificate),
                key_file=stored, key_name=path.name if stored else None)


@device.get("/protocol")
def protocol():
    return page("protocol.html", calls=list(g.bank.log)[::-1])


@device.post("/protocol/clear")
def clear_protocol():
    g.bank.log.clear()
    return go("protocol")
