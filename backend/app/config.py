import logging
import os
from pathlib import Path

log = logging.getLogger("bank")

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("BANK_DATA_DIR", BASE_DIR / "data")).resolve()
DB_PATH = DATA_DIR / "bank.db"
KEY_DIR = DATA_DIR / "keys"

_DEV_PASSPHRASE = "dev-only-insecure-passphrase"
KEY_PASSPHRASE = os.getenv("BANK_KEY_PASSPHRASE", _DEV_PASSPHRASE)
if KEY_PASSPHRASE == _DEV_PASSPHRASE:
    log.warning("BANK_KEY_PASSPHRASE is not set: using an insecure development passphrase.")

CORS_ORIGINS = [
    o.strip()
    for o in os.getenv("BANK_CORS_ORIGINS", "http://localhost:5173,http://localhost:3000").split(",")
    if o.strip()
]

SESSION_TTL_SECONDS = 30 * 60

PAYMENT_MAX_AGE_SECONDS = 5 * 60
MAX_TRANSFER_CENTS = 10_000_00
CURRENCY = "CAD"

INITIAL_BALANCE_CENTS = 1_000_00

MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 15 * 60
