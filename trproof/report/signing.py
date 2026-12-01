"""Ed25519 report signing and verification for TrProof."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from trproof.models import AssessmentReport


_DEFAULT_KEY_DIR = Path(__file__).resolve().parent.parent / "keys"
DEFAULT_PRIVATE_KEY_PATH = _DEFAULT_KEY_DIR / "default_ed25519_priv.pem"
DEFAULT_PUBLIC_KEY_PATH = _DEFAULT_KEY_DIR / "default_ed25519_pub.pem"


def canonical_payload_bytes(report: AssessmentReport) -> bytes:
    data = report.model_dump()
    for field in ("canonical_sha256", "signature_b64", "public_key_b64"):
        data.pop(field, None)
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _load_private_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Not an Ed25519 private key")
    return key


def _load_public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Not an Ed25519 public key")
    return key


def sign_report(
    report: AssessmentReport, private_key_path: Path | None = None
) -> AssessmentReport:
    report = report.model_copy(deep=True)
    key_path = private_key_path if private_key_path is not None else DEFAULT_PRIVATE_KEY_PATH
    private_key = _load_private_key(key_path)

    payload = canonical_payload_bytes(report)
    report.canonical_sha256 = hashlib.sha256(payload).hexdigest()
    signature = private_key.sign(payload)
    report.signature_b64 = base64.b64encode(signature).decode("ascii")

    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    report.public_key_b64 = base64.b64encode(public_pem).decode("ascii")

    return report


def verify_report(
    report_path: Path, public_key_path: Path | None = None
) -> tuple[Literal["VALID", "INVALID", "TAMPERED"], str]:
    # Parse JSON
    try:
        report = AssessmentReport.model_validate_json(
            report_path.read_text(encoding="utf-8")
        )
    except Exception:
        return ("INVALID", "Malformed JSON report")

    try:
        payload = canonical_payload_bytes(report)
    except Exception:
        return ("INVALID", "Malformed report payload")

    actual_sha256 = hashlib.sha256(payload).hexdigest()
    if actual_sha256 != report.canonical_sha256:
        return ("TAMPERED", "Canonical SHA-256 hash mismatch: report content was modified after signing.")

    # Determine public keys to check.
    keys_to_check: list[Ed25519PublicKey] = []
    if public_key_path is not None:
        try:
            keys_to_check.append(_load_public_key(public_key_path))
        except Exception:
            return ("INVALID", "Invalid public key PEM")
    else:
        try:
            embedded_key = serialization.load_pem_public_key(
                base64.b64decode(report.public_key_b64)
            )
            if not isinstance(embedded_key, Ed25519PublicKey):
                raise ValueError("Not an Ed25519 public key")
            keys_to_check.append(embedded_key)
        except Exception:
            return ("TAMPERED", "Invalid embedded public key")
        try:
            keys_to_check.append(_load_public_key(DEFAULT_PUBLIC_KEY_PATH))
        except Exception:
            return ("INVALID", "Bundled public key unavailable")

    # Decode signature
    try:
        signature = base64.b64decode(report.signature_b64, validate=True)
    except Exception:
        return ("TAMPERED", "Invalid signature encoding")

    for public_key in keys_to_check:
        try:
            public_key.verify(signature, payload)
        except InvalidSignature:
            return ("TAMPERED", "Ed25519 cryptographic signature verification failed.")

    return ("VALID", f"Verified Ed25519 signature and SHA-256 digest ({actual_sha256[:16]}...).")