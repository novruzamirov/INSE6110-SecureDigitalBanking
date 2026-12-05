import os
from pathlib import Path

FRONTEND_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = FRONTEND_DIR.parent / "backend"

PORT = int(os.getenv("FRONTEND_PORT", "3000"))
BANK_API_URL = os.getenv("BANK_API_URL", "http://127.0.0.1:8000")

DATA_DIR = Path(os.getenv("FRONTEND_DATA_DIR", FRONTEND_DIR / "data")).resolve()

BANK_DATA_DIR = Path(os.getenv("BANK_DATA_DIR", BACKEND_DIR / "data")).resolve()
