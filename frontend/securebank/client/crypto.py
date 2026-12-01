"""Customer-side cryptography. Everything comes from the `cryptography` library.

Written separately from the bank's code on purpose: both sides only share the protocol
described in backend/README.md, exactly like a real bank and a real banking app.
"""

import base64
import hashlib
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CURVE = ec.SECP256R1()
HANDSHAKE_LABEL = b"SDB-HANDSHAKE-V1"
SESSION_INFO = b"SDB session key v1"


# ---------------------------------------------------------------- encoding

def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def canonical_json(obj) -> bytes:
    """Same bytes for the same content: sorted keys, no whitespace. This is what gets signed."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def random_bytes(count: int) -> bytes:
    return os.urandom(count)


# ---------------------------------------------------------------- AES-256-GCM

def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Raises InvalidTag if the key, the ciphertext or the associated data is wrong."""
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


# ---------------------------------------------------------------- ECDH + HKDF

def new_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(CURVE)


def public_raw(public_key: ec.EllipticCurvePublicKey) -> bytes:
    return public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def public_from_raw(raw: bytes) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, raw)


def derive_session_key(private_key: ec.EllipticCurvePrivateKey, peer: ec.EllipticCurvePublicKey,
                       session_id: str) -> bytes:
    shared = private_key.exchange(ec.ECDH(), peer)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=session_id.encode(), info=SESSION_INFO).derive(shared)


# ---------------------------------------------------------------- ECDSA P-256 / SHA-256 (raw r||s)

def sign(private_key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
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


# ---------------------------------------------------------------- key files

def public_pem(public_key) -> str:
    return public_key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def private_pem_encrypted(private_key, password: str) -> bytes:
    return private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.BestAvailableEncryption(password.encode("utf-8")))


def load_private_pem(data: bytes, password: str) -> ec.EllipticCurvePrivateKey:
    return serialization.load_pem_private_key(data, password=password.encode("utf-8"))
