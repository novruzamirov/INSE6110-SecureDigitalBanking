"""What a customer's device stores on disk: the pinned CA certificate and encrypted private keys."""

import hashlib
import os
from pathlib import Path

from cryptography import x509

from . import crypto, trust


class DeviceStore:
    """Files of one device. With folder=None nothing is written (throwaway device used by the attack lab)."""

    def __init__(self, folder: Path | None):
        self.folder = folder
        self._memory_ca: x509.Certificate | None = None

    # ---- trust anchor
    @property
    def _ca_path(self) -> Path:
        return self.folder / "trusted_ca.pem"

    def pinned_ca(self) -> x509.Certificate | None:
        if self.folder is None:
            return self._memory_ca
        return trust.load(self._ca_path.read_text()) if self._ca_path.exists() else None

    def pin_ca(self, pem: str) -> None:
        if self.folder is None:
            self._memory_ca = trust.load(pem)
        else:
            self._write(self._ca_path, pem.encode("ascii"))

    def forget_ca(self) -> None:
        self._memory_ca = None
        if self.folder is not None:
            self._ca_path.unlink(missing_ok=True)

    # ---- private keys
    def key_path(self, username: str) -> Path | None:
        # Hashed file name: user input never becomes a path, and "Bob"/"bob" do not collide on macOS.
        name = hashlib.sha256(username.encode("utf-8")).hexdigest()[:24]
        return None if self.folder is None else self.folder / "keys" / f"{name}.pem"

    def has_key(self, username: str) -> bool:
        path = self.key_path(username)
        return path is not None and path.exists()

    def save_key(self, username: str, private_key, password: str) -> None:
        path = self.key_path(username)
        if path is not None:
            self._write(path, crypto.private_pem_encrypted(private_key, password))

    def load_key(self, username: str, password: str):
        path = self.key_path(username)
        if path is None or not path.exists():
            return None
        return crypto.load_private_pem(path.read_bytes(), password)

    @staticmethod
    def _write(path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp.pem")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # readable by the owner only
        with os.fdopen(descriptor, "wb") as file:
            file.write(data)
        os.replace(temporary, path)
