"""Frontend settings (environment variables with defaults)."""

import os
from pathlib import Path

FRONTEND_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = FRONTEND_DIR.parent / "backend"

PORT = int(os.getenv("FRONTEND_PORT", "3000"))
BANK_API_URL = os.getenv("BANK_API_URL", "http://127.0.0.1:8000")

# Customer devices keep their (encrypted) private keys and the pinned CA certificate here. Git-ignored.
DATA_DIR = Path(os.getenv("FRONTEND_DATA_DIR", FRONTEND_DIR / "data")).resolve()

# Only used by the "Data at rest" demo page, which looks at the bank's database like a thief would.
BANK_DATA_DIR = Path(os.getenv("BANK_DATA_DIR", BACKEND_DIR / "data")).resolve()
