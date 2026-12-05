import binascii
import secrets

from fastapi import APIRouter, HTTPException

from ..crypto import b64d, b64e, derive_session_key, generate_ec_key, public_key_from_raw, public_key_to_raw, sign
from ..pki import cert_fingerprint, cert_to_pem, keystore
from ..schemas import HandshakeRequest
from ..secure_channel import sessions

router = APIRouter(prefix="/api", tags=["public"])

HANDSHAKE_LABEL = b"SDB-HANDSHAKE-V1"


@router.get("/health")
def health():
    return {"status": "ok"}


@router.get("/pki/ca-certificate")
def ca_certificate():
    cert = keystore().ca_cert
    return {"certificate_pem": cert_to_pem(cert), "fingerprint_sha256": cert_fingerprint(cert)}


@router.get("/pki/bank-certificate")
def bank_certificate():
    cert = keystore().bank_cert
    return {"certificate_pem": cert_to_pem(cert), "fingerprint_sha256": cert_fingerprint(cert)}


@router.post("/session/handshake")
def handshake(body: HandshakeRequest):
    try:
        client_raw = b64d(body.client_public_key)
        if len(client_raw) != 65:
            raise ValueError("expected uncompressed point")
        client_pub = public_key_from_raw(client_raw)
    except (ValueError, binascii.Error):
        raise HTTPException(status_code=400, detail="Invalid client public key") from None

    server_key = generate_ec_key()
    server_raw = public_key_to_raw(server_key.public_key())
    session_id = secrets.token_urlsafe(24)

    key = derive_session_key(server_key, client_pub, salt=session_id.encode())
    session = sessions.create(key, session_id)

    transcript = HANDSHAKE_LABEL + client_raw + server_raw + session_id.encode()
    return {
        "session_id": session.id,
        "server_public_key": b64e(server_raw),
        "signature": b64e(sign(keystore().bank_key, transcript)),
        "expires_at": int(session.expires_at),
    }
