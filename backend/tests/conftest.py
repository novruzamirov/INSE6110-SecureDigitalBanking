import os
import tempfile

import pytest

# Use a throwaway data directory (keys + database) for the whole test run.
os.environ["BANK_DATA_DIR"] = tempfile.mkdtemp(prefix="sdb-test-")
os.environ["BANK_KEY_PASSPHRASE"] = "test-passphrase"

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402
from tests.secure_client import SecureClient  # noqa: E402


@pytest.fixture(scope="session")
def http():
    with TestClient(app) as client:
        yield client


@pytest.fixture
def new_client(http):
    return lambda: SecureClient(http).connect()


@pytest.fixture
def alice_bob(new_client):
    """Two registered, logged-in customers; Bob is saved as Alice's recipient."""
    import uuid
    alice, bob = new_client(), new_client()
    a_name, b_name = f"alice_{uuid.uuid4().hex[:8]}", f"bob_{uuid.uuid4().hex[:8]}"
    _, a = alice.register(a_name, full_name="Alice")
    _, b = bob.register(b_name, full_name="Bob")
    assert alice.login(a_name)[0] == 200 and bob.login(b_name)[0] == 200
    assert alice.call("/api/recipients/add", {"account_number": b["account_number"], "nickname": "Bob"})[0] == 200
    return alice, a["account_number"], bob, b["account_number"]
