"""Request models. Secure-endpoint models describe the *decrypted* `data` field of the envelope."""

from pydantic import BaseModel, ConfigDict, Field

from . import config

ACCOUNT_NUMBER = r"^\d{10}$"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


# ---------------------------------------------------------------- public

class HandshakeRequest(Strict):
    client_public_key: str = Field(description="Base64 uncompressed P-256 point (WebCrypto 'raw' export)")


# ---------------------------------------------------------------- auth

class RegisterRequest(Strict):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_]+$")
    password: str = Field(min_length=10, max_length=128)
    full_name: str = Field(min_length=1, max_length=100)
    public_key_pem: str = Field(max_length=1000, description="Customer's ECDSA P-256 public key (PEM, SPKI)")


class LoginRequest(Strict):
    username: str = Field(max_length=32)
    password: str = Field(max_length=128)


# ---------------------------------------------------------------- recipients

class AddRecipientRequest(Strict):
    account_number: str = Field(pattern=ACCOUNT_NUMBER)
    nickname: str = Field(min_length=1, max_length=50)


class RemoveRecipientRequest(Strict):
    recipient_id: int


# ---------------------------------------------------------------- transfers

class PaymentPayload(Strict):
    """The exact object the customer signs (canonical JSON: sorted keys, no whitespace)."""
    payment_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
                            description="Random UUIDv4, unique per payment")
    sender_account: str = Field(pattern=ACCOUNT_NUMBER)
    recipient_account: str = Field(pattern=ACCOUNT_NUMBER)
    amount_cents: int = Field(gt=0, le=config.MAX_TRANSFER_CENTS)
    currency: str = Field(pattern=f"^{config.CURRENCY}$")
    nonce: str = Field(min_length=16, max_length=64, description="Base64 random value (>= 16 bytes)")
    timestamp: int = Field(description="Unix time in seconds")


class TransferRequest(Strict):
    payment: PaymentPayload
    signature: str = Field(description="Base64 ECDSA-P256-SHA256 signature (raw r||s) over canonical JSON of payment")
