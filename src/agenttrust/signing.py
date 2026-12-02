"""Mandate issuance and verification with Ed25519 (pyca/cryptography).

Signed bytes = ``b"agenttrust-mandate-v2\\n"`` + canonical JSON of the mandate
without its ``signature`` field. The domain-separation prefix prevents a
signature over a mandate from being reused for any other message type.

Trust assumption: whoever can read the issuer private key, or write the
trusted key directory, can mint mandates. Both live in the AgentTrust home
directory, which the agent must not be able to access. See docs/THREAT_MODEL.md.
"""

from __future__ import annotations

import base64
import hashlib
import os
import pathlib
from typing import Any

from .canonical import canonical_dumps
from .errors import SignatureError
from .fsutil import write_private_file

ALG = "Ed25519"
DOMAIN = b"agenttrust-mandate-v2\n"


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise SignatureError(
            "the 'cryptography' package is required for signed mandates: pip install cryptography"
        ) from exc
    return InvalidSignature, serialization, Ed25519PrivateKey, Ed25519PublicKey


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    if not isinstance(text, str) or not text or len(text) > 200:
        raise SignatureError("malformed signature value")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError) as exc:
        raise SignatureError("malformed signature value") from exc
    if _b64e(raw) != text:
        # Reject non-canonical encodings (e.g. non-zero padding bits) so each
        # signature has exactly one accepted textual form.
        raise SignatureError("non-canonical signature encoding")
    return raw


def key_id_for(public_raw: bytes) -> str:
    return "ed25519:" + hashlib.sha256(public_raw).hexdigest()[:16]


def signing_bytes(mandate: dict[str, Any]) -> bytes:
    payload = {k: v for k, v in mandate.items() if k != "signature"}
    return DOMAIN + canonical_dumps(payload).encode("utf-8")


class IssuerKey:
    """An Ed25519 private key held by the local issuing principal."""

    def __init__(self, private_key: Any):
        _, serialization, _, _ = _crypto()
        self._key = private_key
        self.public_raw = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.key_id = key_id_for(self.public_raw)

    @classmethod
    def generate(cls) -> IssuerKey:
        _, _, priv_cls, _ = _crypto()
        return cls(priv_cls.generate())

    @classmethod
    def load(cls, path: pathlib.Path) -> IssuerKey:
        _, serialization, priv_cls, _ = _crypto()
        try:
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        except (OSError, ValueError, TypeError) as exc:
            raise SignatureError(f"cannot load issuer key {path}: {exc}") from exc
        if not isinstance(key, priv_cls):
            raise SignatureError("issuer key is not an Ed25519 key")
        return cls(key)

    def save(self, private_path: pathlib.Path, public_path: pathlib.Path) -> None:
        _, serialization, _, _ = _crypto()
        pem = self._key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        write_private_file(private_path, pem, exclusive=True)
        write_private_file(public_path, public_pem(self.public_raw).encode("ascii"), mode=0o644)

    def sign(self, mandate: dict[str, Any]) -> dict[str, Any]:
        signed = {k: v for k, v in mandate.items() if k != "signature"}
        signed["signature"] = {
            "alg": ALG,
            "key_id": self.key_id,
            "value": _b64e(self._key.sign(signing_bytes(signed))),
        }
        return signed


def public_pem(public_raw: bytes) -> str:
    _, serialization, _, pub_cls = _crypto()
    return (
        pub_cls.from_public_bytes(public_raw)
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )


def load_trusted_keys(directory: pathlib.Path) -> dict[str, Any]:
    """Load ``*.pub`` PEM Ed25519 public keys, keyed by their key id."""
    _, serialization, _, pub_cls = _crypto()
    keys: dict[str, Any] = {}
    if not directory.is_dir():
        return keys
    for path in sorted(directory.glob("*.pub")):
        try:
            key = serialization.load_pem_public_key(path.read_bytes())
        except (OSError, ValueError, TypeError) as exc:
            raise SignatureError(f"cannot load trusted key {path.name}: {exc}") from exc
        if not isinstance(key, pub_cls):
            raise SignatureError(f"trusted key {path.name} is not an Ed25519 key")
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        keys[key_id_for(raw)] = key
    return keys


def verify_mandate(mandate: dict[str, Any], trusted_keys: dict[str, Any]) -> str:
    """Verify the mandate signature; return the key id or raise SignatureError."""
    invalid_signature, _, _, _ = _crypto()
    sig = mandate.get("signature")
    if not isinstance(sig, dict):
        raise SignatureError("mandate is not signed")
    if set(sig) != {"alg", "key_id", "value"} or sig.get("alg") != ALG:
        raise SignatureError("unsupported signature format; expected Ed25519")
    key = trusted_keys.get(sig.get("key_id"))
    if key is None:
        raise SignatureError(f"mandate signed by untrusted key {sig.get('key_id')!r}")
    try:
        key.verify(_b64d(sig["value"]), signing_bytes(mandate))
    except invalid_signature as exc:
        raise SignatureError("mandate signature is invalid (mandate modified or forged)") from exc
    return sig["key_id"]


def random_mandate_id() -> str:
    return "mdt_" + _b64e(os.urandom(12))
