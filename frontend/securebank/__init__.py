"""SecureBank web interface (Flask). Every page is rendered in Python; there is no JavaScript."""

import hmac
import json
import secrets
import threading
import time

from flask import Flask, abort, render_template, request, session
from werkzeug.exceptions import SecurityError

from . import settings
from .client import BankClient, BankUnreachable
from .client.device import DeviceStore

DEVICES = {
    "a": {"id": "a", "name": "Customer A's device", "short": "Customer A"},
    "b": {"id": "b", "name": "Customer B's device", "short": "Customer B"},
}


class ClientRegistry:
    """One BankClient per (browser, device), kept in memory: session keys are never written to disk."""

    def __init__(self, base_url: str, data_dir):
        self.base_url, self.data_dir = base_url, data_dir
        self._clients: dict[tuple[str, str], BankClient] = {}
        self._lock = threading.Lock()

    def get(self, browser: str, device: str) -> BankClient:
        with self._lock:
            key = (browser, device)
            if key not in self._clients:
                self._clients[key] = BankClient(self.base_url, DeviceStore(self.data_dir / f"device-{device}"))
            return self._clients[key]


def money(cents: int) -> str:
    sign = "-" if cents < 0 else ""
    return f"{sign}${abs(cents) // 100:,}.{abs(cents) % 100:02d}"


def create_app(**overrides) -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=secrets.token_bytes(32),
        SESSION_COOKIE_NAME="securebank_frontend",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        TRUSTED_HOSTS=["127.0.0.1", "localhost"],  # refuse requests through other host names (DNS rebinding)
        MAX_CONTENT_LENGTH=64 * 1024,
        BANK_API_URL=settings.BANK_API_URL,
        DATA_DIR=settings.DATA_DIR,
        BANK_DATA_DIR=settings.BANK_DATA_DIR,
    )
    app.config.update(overrides)
    app.extensions["clients"] = ClientRegistry(app.config["BANK_API_URL"], app.config["DATA_DIR"])

    from . import lab_views, views
    app.register_blueprint(views.home)
    app.register_blueprint(views.device)
    app.register_blueprint(lab_views.lab)

    @app.before_request
    def protect_forms():
        """Every form carries a secret token, so another website cannot submit payments for the customer."""
        session.setdefault("browser", secrets.token_urlsafe(16))
        session.setdefault("csrf", secrets.token_urlsafe(32))
        if request.method == "POST" and not hmac.compare_digest(
                request.form.get("csrf", "").encode(), session["csrf"].encode()):
            abort(400, "The form has expired. Go back, reload the page and try again.")

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(BankUnreachable)
    def unreachable(error):
        return render_template("error.html", title="The bank is not reachable", message=str(error),
                               hint="Start the backend, then reload this page."), 503

    @app.errorhandler(400)
    @app.errorhandler(404)
    @app.errorhandler(405)
    def http_error(error):
        if isinstance(error, SecurityError):  # unknown host name: no page can be built for it
            return "Open this site through http://127.0.0.1", 400
        return render_template("error.html", title=f"{error.code} · {error.name}", message=error.description,
                               hint=""), error.code

    app.jinja_env.filters["money"] = money
    app.jinja_env.filters["when"] = lambda ts: time.strftime("%b %d, %Y · %H:%M:%S", time.localtime(ts))
    app.jinja_env.filters["clock"] = lambda ts: time.strftime("%H:%M:%S", time.localtime(ts))
    app.jinja_env.filters["pretty"] = lambda obj: json.dumps(obj, indent=2, ensure_ascii=False)
    app.jinja_env.globals.update(csrf=lambda: session["csrf"], devices=DEVICES)
    return app
