"""Demonstration pages: attacks on the running bank, backend functions, data at rest, coverage."""

from pathlib import Path

from flask import Blueprint, abort, current_app, redirect, render_template, request, session, url_for

from . import DEVICES
from .client import BankClient, BankError, TrustError
from .client.device import DeviceStore
from .lab import attacks, functions, storage

lab = Blueprint("lab", __name__, url_prefix="/lab")

# Results of the last run, per browser.
_results: dict[str, dict[str, attacks.Outcome]] = {}


@lab.get("/attacks")
def attack_list():
    done = _results.get(session["browser"], {})
    groups = [(key, title, text, [a for a in attacks.ATTACKS if a.group == key]) for key, title, text in attacks.GROUPS]
    return render_template("lab_attacks.html", groups=groups, results=done, total=len(attacks.ATTACKS),
                           blocked=sum(o.blocked for o in done.values()))


@lab.post("/attacks")
def run_attack():
    chosen = request.form.get("attack", "")
    selected = [a for a in attacks.ATTACKS if chosen in ("all", a.id, f"group:{a.group}")]
    if not selected:
        abort(400, "Unknown attack")
    environment = attacks.Lab(current_app.config["BANK_API_URL"])
    done = _results.setdefault(session["browser"], {})
    for item in selected:
        done[item.id] = attacks.run(item, environment)
    anchor = selected[0].id if len(selected) == 1 else selected[0].group if chosen != "all" else "top"
    return redirect(url_for("lab.attack_list", _anchor=anchor))


@lab.get("/functions")
def function_list():
    try:
        demos = functions.run_all()
    except functions.BackendMissing as error:
        return render_template("error.html", title="Backend code not found", message=str(error), hint=""), 503
    groups = [(m, title, [d for d in demos if d.module == m]) for m, title in functions.MODULES.items()]
    return render_template("lab_functions.html", groups=groups, demos=demos,
                           checks=sum(len(d.checks) for d in demos),
                           passed=sum(ok for d in demos for _, ok in d.checks))


@lab.get("/storage")
def data_at_rest():
    data_dir = Path(current_app.config["BANK_DATA_DIR"])
    registry = current_app.extensions["clients"]
    known, owners = [], []
    for device_id, device in DEVICES.items():
        client = registry.get(session["browser"], device_id)
        if not client.logged_in:
            continue
        try:
            summary = client.summary()
            owners.append((device, summary))
            known.append((f"{device['short']}: full name", summary["full_name"]))
            known += [(f"{device['short']}: recipient nickname", r["nickname"]) for r in client.recipients()]
            known.append((f"{device['short']}: username", summary["username"]))
            known.append((f"{device['short']}: account number", summary["account_number"]))
        except (BankError, TrustError):
            continue
    return render_template("lab_storage.html", tables=storage.read_tables(data_dir), path=data_dir,
                           found=storage.search(data_dir, known), owners=owners,
                           bank_keys=storage.key_files(data_dir / "keys"),
                           device_keys=[(DEVICES[d], storage.key_files(
                               Path(current_app.config["DATA_DIR"]) / f"device-{d}" / "keys")) for d in DEVICES])


@lab.get("/coverage")
def coverage():
    """Compares the endpoints the running backend publishes with the ones this interface uses."""
    used = {
        "GET /api/health": "Start page", "GET /api/pki/ca-certificate": "Secure channel",
        "GET /api/pki/bank-certificate": "Secure channel", "POST /api/session/handshake": "Secure channel",
        "POST /api/auth/register": "Register", "POST /api/auth/login": "Log in", "POST /api/auth/logout": "Log out",
        "POST /api/account/summary": "Overview", "POST /api/account/transactions": "Transactions",
        "POST /api/recipients/list": "Recipients", "POST /api/recipients/add": "Recipients",
        "POST /api/recipients/remove": "Recipients", "POST /api/transfers": "Send money",
        "POST /api/notifications": "Notifications",
    }
    response = BankClient(current_app.config["BANK_API_URL"], DeviceStore(None)).raw("GET", "/openapi.json")
    published = sorted(f"{method.upper()} {path}" for path, methods in response.json()["paths"].items() for method in methods)
    return render_template("lab_coverage.html", endpoints=[(e, used.get(e)) for e in published],
                           code=functions.coverage())
