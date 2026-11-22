"""Simulated public-key infrastructure.

- A Certificate Authority (CA) with a self-signed root certificate.
- The bank's signing key, certified by the CA (clients verify it before opening a secure channel).
- Customer certificates issued by the CA at registration (customers keep their private keys).
- The symmetric storage key used for encryption at rest.

Private keys are stored on disk encrypted with BANK_KEY_PASSPHRASE.
"""

import datetime as dt
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from . import config
from .crypto import CURVE, FieldCipher, generate_ec_key


@dataclass
class KeyStore:
    ca_key: ec.EllipticCurvePrivateKey
    ca_cert: x509.Certificate
    bank_key: ec.EllipticCurvePrivateKey
    bank_cert: x509.Certificate
    storage: FieldCipher


_keystore: KeyStore | None = None


def keystore() -> KeyStore:
    if _keystore is None:
        raise RuntimeError("Key store not initialised")
    return _keystore


def cert_to_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def cert_fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


# ---------------------------------------------------------------- certificate issuing

def _name(common_name: str, org: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
    ])


def _issue(subject: x509.Name, public_key, issuer: x509.Name, issuer_key, days: int,
           is_ca: bool, key_usage: x509.KeyUsage) -> x509.Certificate:
    now = dt.datetime.now(dt.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), critical=True)
        .add_extension(key_usage, critical=True)
        .sign(issuer_key, hashes.SHA256())
    )


def _key_usage(*, signing: bool = False, non_repudiation: bool = False, cert_sign: bool = False) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=signing, content_commitment=non_repudiation, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=cert_sign, crl_sign=cert_sign,
        encipher_only=False, decipher_only=False,
    )


def issue_customer_certificate(public_key: ec.EllipticCurvePublicKey, username: str) -> x509.Certificate:
    ks = keystore()
    return _issue(_name(username, "Secure Digital Bank Customers"), public_key, ks.ca_cert.subject, ks.ca_key,
                  days=365, is_ca=False, key_usage=_key_usage(signing=True, non_repudiation=True))


def verify_certificate(cert: x509.Certificate) -> bool:
    """Check the certificate was signed by our CA and is within its validity period."""
    ks = keystore()
    try:
        cert.verify_directly_issued_by(ks.ca_cert)
    except Exception:  # invalid signature, wrong issuer, unsupported algorithm
        return False
    now = dt.datetime.now(dt.timezone.utc)
    return cert.not_valid_before_utc <= now <= cert.not_valid_after_utc


def load_customer_public_key(pem: str) -> ec.EllipticCurvePublicKey:
    """Parse a customer-supplied PEM public key. Only ECDSA P-256 keys are accepted."""
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != CURVE.name:
        raise ValueError("Public key must be an EC P-256 key")
    return key


# ---------------------------------------------------------------- persistence

def _save_key(path: Path, key, passphrase: bytes) -> None:
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.BestAvailableEncryption(passphrase)))


def _load_key(path: Path, passphrase: bytes):
    return serialization.load_pem_private_key(path.read_bytes(), password=passphrase)


def init_keystore() -> KeyStore:
    """Load the CA/bank keys from disk, creating them on first start."""
    global _keystore
    config.KEY_DIR.mkdir(parents=True, exist_ok=True)
    passphrase = config.KEY_PASSPHRASE.encode("utf-8")
    paths = {n: config.KEY_DIR / n for n in ("ca_key.pem", "ca_cert.pem", "bank_key.pem", "bank_cert.pem", "storage.salt")}

    if not paths["ca_key.pem"].exists():
        ca_key = generate_ec_key()
        ca_name = _name("SDB Root Certificate Authority", "INSE6110 Simulated CA")
        ca_cert = _issue(ca_name, ca_key.public_key(), ca_name, ca_key, days=5 * 365,
                         is_ca=True, key_usage=_key_usage(cert_sign=True))
        _save_key(paths["ca_key.pem"], ca_key, passphrase)
        paths["ca_cert.pem"].write_text(cert_to_pem(ca_cert))
    ca_key = _load_key(paths["ca_key.pem"], passphrase)
    ca_cert = x509.load_pem_x509_certificate(paths["ca_cert.pem"].read_bytes())

    if not paths["bank_key.pem"].exists():
        bank_key = generate_ec_key()
        bank_cert = _issue(_name("Secure Digital Bank", "Secure Digital Bank"), bank_key.public_key(),
                           ca_cert.subject, ca_key, days=2 * 365, is_ca=False,
                           key_usage=_key_usage(signing=True, non_repudiation=True))
        _save_key(paths["bank_key.pem"], bank_key, passphrase)
        paths["bank_cert.pem"].write_text(cert_to_pem(bank_cert))
    bank_key = _load_key(paths["bank_key.pem"], passphrase)
    bank_cert = x509.load_pem_x509_certificate(paths["bank_cert.pem"].read_bytes())

    # The storage (at-rest) key is derived from the passphrase with scrypt and a random salt,
    # so it never needs to be written to disk.
    if not paths["storage.salt"].exists():
        paths["storage.salt"].write_bytes(os.urandom(16))
    storage_key = hashlib.scrypt(passphrase, salt=paths["storage.salt"].read_bytes(), n=2**14, r=8, p=1, dklen=32)

    _keystore = KeyStore(ca_key, ca_cert, bank_key, bank_cert, FieldCipher(storage_key))
    return _keystore
