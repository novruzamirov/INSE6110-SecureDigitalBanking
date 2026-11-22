"""Cryptographic primitives used by the bank.

Everything is built on the `cryptography` library; nothing here is home-made crypto.

- AES-256-GCM            authenticated symmetric encryption (channel + data at rest)
- ECDH P-256 + HKDF      session key establishment
- ECDSA P-256 / SHA-256  digital signatures (raw r||s format, compatible with WebCrypto)
- SHA-256                hashing for integrity checks
- scrypt                 password hashing (slow, salted)
"""

import base64
import hashlib
import hmac
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CURVE = ec.SECP256R1()
GCM_NONCE_BYTES = 12


# ---------------------------------------------------------------- encoding helpers

def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def canonical_json(obj) -> bytes:
    """Deterministic JSON encoding (sorted keys, no whitespace) so signatures are reproducible."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- authenticated encryption

def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """AES-256-GCM encrypt. Returns (nonce, ciphertext||tag). A fresh random nonce is used every time."""
    nonce = os.urandom(GCM_NONCE_BYTES)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """AES-256-GCM decrypt. Raises cryptography.exceptions.InvalidTag if anything was altered."""
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


class FieldCipher:
    """Encrypts individual database fields at rest.

    The `context` (e.g. "accounts.balance:1234567890") is used as associated data, so a ciphertext
    copied into another row or column fails to decrypt instead of silently being accepted.
    """

    def __init__(self, key: bytes):
        self._key = key

    def encrypt(self, value: str, context: str) -> str:
        nonce, ct = aead_encrypt(self._key, value.encode("utf-8"), context.encode("utf-8"))
        return b64e(nonce + ct)

    def decrypt(self, token: str, context: str) -> str:
        raw = b64d(token)
        return aead_decrypt(self._key, raw[:GCM_NONCE_BYTES], raw[GCM_NONCE_BYTES:], context.encode("utf-8")).decode("utf-8")


# ---------------------------------------------------------------- key exchange

def generate_ec_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(CURVE)


def public_key_to_raw(public_key: ec.EllipticCurvePublicKey) -> bytes:
    """Uncompressed point (65 bytes), the same as WebCrypto's 'raw' export."""
    return public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def public_key_from_raw(raw: bytes) -> ec.EllipticCurvePublicKey:
    """Raises ValueError if the bytes are not a valid point on P-256."""
    return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, raw)


def derive_session_key(private_key: ec.EllipticCurvePrivateKey, peer_public: ec.EllipticCurvePublicKey,
                       salt: bytes) -> bytes:
    """ECDH shared secret -> HKDF-SHA256 -> 256-bit AES key."""
    shared = private_key.exchange(ec.ECDH(), peer_public)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"SDB session key v1").derive(shared)


# ---------------------------------------------------------------- digital signatures

def sign(private_key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    """ECDSA-SHA256 signature encoded as raw r||s (64 bytes)."""
    r, s = decode_dss_signature(private_key.sign(data, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify(public_key: ec.EllipticCurvePublicKey, signature: bytes, data: bytes) -> bool:
    if len(signature) != 64:
        return False
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    try:
        public_key.verify(der, data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# ---------------------------------------------------------------- password hashing

_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 1


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${b64e(salt)}${b64e(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, expected = stored.split("$")
        digest = hashlib.scrypt(password.encode("utf-8"), salt=b64d(salt), n=int(n), r=int(r), p=int(p), dklen=32)
    except ValueError:
        return False
    return hmac.compare_digest(digest, b64d(expected))  # constant-time comparison
