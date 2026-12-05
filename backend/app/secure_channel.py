import json
import secrets
import threading
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ValidationError

from . import config
from .crypto import aead_decrypt, aead_encrypt, b64d, b64e, canonical_json


@dataclass
class Session:
    id: str
    key: bytes
    expires_at: float
    last_seq: int = 0
    user_id: int | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)


class SessionStore:
    def __init__(self):
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def create(self, key: bytes, session_id: str | None = None) -> Session:
        session = Session(id=session_id or secrets.token_urlsafe(24), key=key,
                          expires_at=time.time() + config.SESSION_TTL_SECONDS)
        with self._lock:
            self._purge_expired()
            self._sessions[session.id] = session
        return session

    def get(self, session_id: str) -> Session | None:
        with self._lock:
            session = self._sessions.get(session_id)
            if session and session.expires_at < time.time():
                del self._sessions[session_id]
                return None
            return session

    def delete(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def _purge_expired(self) -> None:
        now = time.time()
        for sid in [s for s, v in self._sessions.items() if v.expires_at < now]:
            del self._sessions[sid]


sessions = SessionStore()


class EncryptedRequest(BaseModel):
    session_id: str
    nonce: str
    ciphertext: str


class EncryptedResponse(BaseModel):
    nonce: str
    ciphertext: str


@dataclass
class SecureContext:
    session: Session
    path: str
    seq: int
    data: dict

    def parse(self, model: type[BaseModel]):
        try:
            return model.model_validate(self.data)
        except ValidationError as e:
            errors = [{"loc": list(err["loc"]), "msg": err["msg"]} for err in e.errors()]
            raise HTTPException(status_code=422, detail=errors) from None

    def reply(self, data) -> dict:
        aad = f"response|{self.session.id}|{self.path}|{self.seq}".encode()
        nonce, ct = aead_encrypt(self.session.key, canonical_json({"seq": self.seq, "data": data}), aad)
        return {"nonce": b64e(nonce), "ciphertext": b64e(ct)}


def secure_channel(request: Request, envelope: EncryptedRequest) -> SecureContext:
    session = sessions.get(envelope.session_id)
    if session is None:
        raise HTTPException(status_code=401, detail="Invalid or expired secure session")

    path = request.url.path
    aad = f"request|{session.id}|{path}".encode()
    try:
        plaintext = aead_decrypt(session.key, b64d(envelope.nonce), b64d(envelope.ciphertext), aad)
        message = json.loads(plaintext)
        seq, data = message["seq"], message["data"]
    except (InvalidTag, ValueError, KeyError, TypeError):
        raise HTTPException(status_code=400, detail="Message could not be authenticated") from None

    if type(seq) is not int or not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Malformed secure message")

    with session.lock:
        if seq <= session.last_seq:
            raise HTTPException(status_code=409, detail="Replayed message rejected")
        session.last_seq = seq

    return SecureContext(session=session, path=path, seq=seq, data=data)


def authenticated(ctx: SecureContext = Depends(secure_channel)) -> SecureContext:
    if ctx.session.user_id is None:
        raise HTTPException(status_code=401, detail="Login required")
    return ctx
