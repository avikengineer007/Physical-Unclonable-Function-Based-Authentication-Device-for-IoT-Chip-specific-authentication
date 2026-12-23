"""Device-side Ed25519 key derivation, signing, and RAM wiping."""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from crypto.fuzzy_extractor import HelperData, reconstruct, wipe_bytearray

DOMAIN_SEP = b"PUF-IOT-AUTH-V1|"


def build_auth_message(nonce: bytes, device_id: str, context: str) -> bytes:
    """Canonical message signed by the device."""
    return DOMAIN_SEP + nonce + b"|" + device_id.encode("utf-8") + b"|" + context.encode("utf-8")


def derive_public_key_bytes(seed: bytearray) -> bytes:
    """Derive 32-byte raw Ed25519 public key from 32-byte PUF seed."""
    priv = Ed25519PrivateKey.from_private_bytes(bytes(seed))
    pub = priv.public_key()
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign_challenge(
    noisy_sram_bits: list[int],
    helper: HelperData,
    nonce: bytes,
    device_id: str,
    context: str,
) -> bytes:
    """Reconstruct PUF seed, sign challenge, and wipe seed from RAM."""
    seed = reconstruct(noisy_sram_bits, helper)
    try:
        priv = Ed25519PrivateKey.from_private_bytes(bytes(seed))
        msg = build_auth_message(nonce, device_id, context)
        return priv.sign(msg)
    finally:
        wipe_bytearray(seed)


def verify_signature(public_key_bytes: bytes, signature: bytes, nonce: bytes, device_id: str, context: str) -> bool:
    """Verify Ed25519 signature over (nonce, device_id, context)."""
    pub = Ed25519PublicKey.from_public_bytes(public_key_bytes)
    msg = build_auth_message(nonce, device_id, context)
    try:
        pub.verify(signature, msg)
        return True
    except Exception:
        return False
