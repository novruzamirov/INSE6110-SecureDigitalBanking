"""Starts the real backend with a throwaway database, and a fresh frontend."""

import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from securebank import create_app, settings

BACKEND_PYTHON = settings.BACKEND_DIR / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


@pytest.fixture(scope="session")
def bank(tmp_path_factory):
    data = tmp_path_factory.mktemp("bank")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    python = str(BACKEND_PYTHON) if BACKEND_PYTHON.exists() else sys.executable
    process = subprocess.Popen(
        [python, "-m", "uvicorn", "app.main:app", "--port", str(port), "--log-level", "warning"],
        cwd=settings.BACKEND_DIR, env={**os.environ, "BANK_DATA_DIR": str(data), "BANK_KEY_PASSPHRASE": "test-only"})
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            httpx.get(f"{url}/api/health", trust_env=False)
            break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        process.kill()
        pytest.fail("The backend did not start: install backend/requirements.txt first")
    yield url, data
    process.terminate()
    process.wait(10)


class Browser:
    """A browser window: follows redirects and fills in the form token like a person would."""

    def __init__(self, app):
        self.client = app.test_client()
        self.token = None
        self.get("/")

    def _remember(self, response):
        match = re.search(r'name="csrf" value="([^"]+)"', response.text)
        self.token = match.group(1) if match else self.token
        return response

    def get(self, path):
        return self._remember(self.client.get(path, follow_redirects=True))

    def post(self, path, **form):
        if self.token is None:
            self.get("/a/connect")
        return self._remember(self.client.post(path, data={"csrf": self.token, **form}, follow_redirects=True))

    def sign_up(self, device, username, full_name, password="correct-horse-battery"):
        self.post(f"/{device}/connect")
        self.post(f"/{device}/register", username=username, full_name=full_name, password=password, password2=password)
        return self.post(f"/{device}/login", username=username, password=password)

    def account(self, device):
        return re.search(r'<dd class="mono">(\d{10})</dd>', self.get(f"/{device}/dashboard").text).group(1)


@pytest.fixture
def app(bank, tmp_path):
    url, data = bank
    return create_app(TESTING=True, BANK_API_URL=url, BANK_DATA_DIR=data, DATA_DIR=Path(tmp_path) / "devices")


@pytest.fixture
def browser(app):
    return Browser(app)
