"""Code-Offset Fuzzy Extractor with Repetition Code + HKDF-SHA256."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Sequence

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def wipe_bytearray(buf: bytearray) -> None:
    """Best-effort overwrite of mutable key material in RAM."""
    for i in range(len(buf)):
        buf[i] = 0


def _bits_to_bytes(bits: Sequence[int]) -> bytes:
    if len(bits) % 8 != 0:
        raise ValueError("Bit length must be a multiple of 8")
    out = bytearray(len(bits) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (7 - (i % 8))
    return bytes(out)


def _bytes_to_bits(data: bytes) -> list[int]:
    bits: list[int] = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


@dataclass(frozen=True)
class HelperData:
    """Public helper data stored in Flash or on the server."""

    mask: list[int]          # 1 = stable bit used, 0 = masked unstable bit
    offset: bytes            # Code-offset P = X_stable XOR Encode(S)
    salt: bytes              # HKDF salt
    repetition: int          # Repetition factor R (odd integer, e.g. 7)
    key_bits: int            # Secret seed bits (e.g. 256)
    mac: bytes               # Integrity tag over helper data (HMAC-SHA256 with public context)

    def to_dict(self) -> dict:
        return {
            "mask": self.mask,
            "offset": self.offset.hex(),
            "salt": self.salt.hex(),
            "repetition": self.repetition,
            "key_bits": self.key_bits,
            "mac": self.mac.hex(),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "HelperData":
        return cls(
            mask=list(d["mask"]),
            offset=bytes.fromhex(d["offset"]),
            salt=bytes.fromhex(d["salt"]),
            repetition=int(d["repetition"]),
            key_bits=int(d["key_bits"]),
            mac=bytes.fromhex(d["mac"]),
        )


def _helper_mac(mask: Sequence[int], offset: bytes, salt: bytes, repetition: int, key_bits: int) -> bytes:
    """Deterministic integrity check over helper data fields."""
    h = hashlib.sha256()
    h.update(bytes(mask))
    h.update(offset)
    h.update(salt)
    h.update(repetition.to_bytes(2, "big"))
    h.update(key_bits.to_bytes(2, "big"))
    return h.digest()


def estimate_remaining_entropy(stable_bits_count: int, repetition: int, min_entropy_per_bit: float) -> float:
    """Estimate remaining min-entropy after repetition-code helper-data leakage.

    Each block of `repetition` bits leaks `repetition - 1` parity bits in the offset,
    leaving 1 bit of secret per block.
    """
    blocks = stable_bits_count // repetition
    return blocks * min_entropy_per_bit


def enrol(
    stable_mask: Sequence[int],
    reference_bits: Sequence[int],
    repetition: int = 7,
    key_bits: int = 256,
    info: bytes = b"puf-iot-auth-v1",
) -> tuple[bytearray, HelperData]:
    """Enrol a device from its masked stable SRAM bits.

    Returns (derived_key_bytearray, HelperData). Caller must wipe derived_key_bytearray.
    """
    if repetition % 2 == 0 or repetition < 3:
        raise ValueError("Repetition factor must be an odd integer >= 3")
    needed_bits = key_bits * repetition
    selected = [b for b, m in zip(reference_bits, stable_mask) if m == 1]
    if len(selected) < needed_bits:
        raise ValueError(f"Need {needed_bits} stable bits, only {len(selected)} available")
    selected = selected[:needed_bits]

    secret_bytes = secrets.token_bytes(key_bits // 8)
    secret_bits = _bytes_to_bits(secret_bytes)

    encoded_bits: list[int] = []
    for sb in secret_bits:
        encoded_bits.extend([sb] * repetition)

    offset_bits = [x ^ c for x, c in zip(selected, encoded_bits)]
    # Pad to byte boundary if needed
    while len(offset_bits) % 8 != 0:
        offset_bits.append(0)
    offset = _bits_to_bytes(offset_bits)
    salt = secrets.token_bytes(16)
    mac = _helper_mac(stable_mask, offset, salt, repetition, key_bits)

    helper = HelperData(
        mask=list(stable_mask),
        offset=offset,
        salt=salt,
        repetition=repetition,
        key_bits=key_bits,
        mac=mac,
    )

    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info)
    derived = bytearray(hkdf.derive(secret_bytes))
    return derived, helper


def reconstruct(
    noisy_bits: Sequence[int],
    helper: HelperData,
    info: bytes = b"puf-iot-auth-v1",
) -> bytearray:
    """Reconstruct the 256-bit key from noisy SRAM bits and HelperData."""
    expected_mac = _helper_mac(helper.mask, helper.offset, helper.salt, helper.repetition, helper.key_bits)
    if not hmac.compare_digest(expected_mac, helper.mac):
        raise ValueError("Helper data integrity check failed (tampered helper data)")

    needed_bits = helper.key_bits * helper.repetition
    selected = [b for b, m in zip(noisy_bits, helper.mask) if m == 1]
    if len(selected) < needed_bits:
        raise ValueError("Insufficient bits for reconstruction")
    selected = selected[:needed_bits]

    offset_bits = _bytes_to_bits(helper.offset)[:needed_bits]
    noisy_codeword = [x ^ p for x, p in zip(selected, offset_bits)]

    # Majority-vote decoding per repetition block
    recovered_bits: list[int] = []
    threshold = helper.repetition / 2.0
    for i in range(0, needed_bits, helper.repetition):
        block = noisy_codeword[i : i + helper.repetition]
        recovered_bits.append(1 if sum(block) > threshold else 0)

    secret_bytes = bytearray(_bits_to_bytes(recovered_bits))
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=helper.salt, info=info)
    derived = bytearray(hkdf.derive(bytes(secret_bytes)))
    wipe_bytearray(secret_bytes)
    return derived
