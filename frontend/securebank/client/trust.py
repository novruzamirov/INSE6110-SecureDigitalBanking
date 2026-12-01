"""Certificate checks made by the customer's device before it trusts the bank."""

import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

BANK_NAME = "Secure Digital Bank"


class TrustError(Exception):
    """The other side could not prove who it is, or a message was altered. Never continue after this."""


def load(pem: str) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(pem.encode("ascii"))
    except ValueError as error:
        raise TrustError("The certificate is not readable") from error


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def common_name(name: x509.Name) -> str:
    values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(values[0].value) if values else "(no name)"


def _check_dates(cert: x509.Certificate, who: str) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise TrustError(f"The {who} certificate is expired or not yet valid")


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def check_ca(ca: x509.Certificate, pinned: x509.Certificate | None) -> None:
    """The CA must be the one this device already trusts, and a valid self-signed CA certificate."""
    if pinned is not None and fingerprint(ca) != fingerprint(pinned):
        raise TrustError("The CA certificate is not the one this device trusts (pinned fingerprint differs)")
    try:
        ca.verify_directly_issued_by(ca)
    except Exception as error:
        raise TrustError("The CA certificate has an invalid self-signature") from error
    if not _is_ca(ca):
        raise TrustError("The CA certificate is not allowed to issue certificates")
    _check_dates(ca, "CA")


def check_issued(cert: x509.Certificate, ca: x509.Certificate, expected_name: str, who: str) -> None:
    """`cert` must be signed by `ca`, in its validity period, for the expected name, with an EC P-256 key."""
    try:
        cert.verify_directly_issued_by(ca)
    except Exception as error:
        raise TrustError(f"The {who} certificate was not signed by the trusted CA") from error
    _check_dates(cert, who)
    if _is_ca(cert):
        raise TrustError(f"The {who} certificate is a CA certificate, not an end-entity certificate")
    if common_name(cert.subject) != expected_name:
        raise TrustError(f"The {who} certificate was issued to '{common_name(cert.subject)}', not '{expected_name}'")
    key = cert.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise TrustError(f"The {who} certificate does not contain an EC P-256 key")


def describe(cert: x509.Certificate) -> dict:
    """Readable certificate fields for the interface."""
    usage = []
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        usage = [label for flag, label in ((ku.digital_signature, "digital signature"),
                                           (ku.content_commitment, "non-repudiation"),
                                           (ku.key_cert_sign, "certificate signing"),
                                           (ku.crl_sign, "CRL signing")) if flag]
    except x509.ExtensionNotFound:
        pass
    return {
        "Subject": cert.subject.rfc4514_string(),
        "Issuer": cert.issuer.rfc4514_string(),
        "Serial number": f"{cert.serial_number:x}",
        "Valid from": cert.not_valid_before_utc.strftime("%Y-%m-%d %H:%M UTC"),
        "Valid until": cert.not_valid_after_utc.strftime("%Y-%m-%d %H:%M UTC"),
        "Key usage": ", ".join(usage) or "(none)",
        "Signature algorithm": "ECDSA with SHA-256" if "ecdsa" in (cert.signature_algorithm_oid._name or "").lower()
                               else cert.signature_algorithm_oid._name,
        "SHA-256 fingerprint": fingerprint(cert),
    }
