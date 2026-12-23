"""Host-side SRAM PUF capture and metrics analysis."""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path
from typing import Iterable, Sequence


def parse_puf_frame(data: bytes) -> bytes:
    """Parse a framed SRAM PUF dump: 'PUF0' + uint16 len + payload + uint32 crc32."""
    if len(data) < 10:
        raise ValueError("Frame too short")
    if data[:4] != b"PUF0":
        raise ValueError("Invalid frame magic")
    length = struct.unpack_from("<H", data, 4)[0]
    expected_total = 6 + length + 4
    if len(data) < expected_total:
        raise ValueError(f"Truncated frame: expected {expected_total}, got {len(data)}")
    payload = data[6 : 6 + length]
    crc_rx = struct.unpack_from("<I", data, 6 + length)[0]
    crc_calc = zlib.crc32(payload) & 0xFFFFFFFF
    if crc_rx != crc_calc:
        raise ValueError(f"CRC mismatch: rx={crc_rx:#010x}, calc={crc_calc:#010x}")
    return payload


def capture_from_serial(port: str, baud: int = 115200, timeout: float = 5.0) -> bytes:
    """Capture a single framed SRAM PUF dump from a serial port."""
    import serial  # type: ignore

    with serial.Serial(port, baudrate=baud, timeout=timeout) as ser:
        buf = bytearray()
        while True:
            chunk = ser.read(4106)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) >= 10 and buf[:4] == b"PUF0":
                length = struct.unpack_from("<H", buf, 4)[0]
                if len(buf) >= 6 + length + 4:
                    break
        return parse_puf_frame(bytes(buf))


def bytes_to_bits(data: bytes) -> list[int]:
    """Convert bytes to a list of bits (MSB first per byte)."""
    bits: list[int] = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def hamming_distance(a: Sequence[int], b: Sequence[int]) -> float:
    """Normalized Hamming distance in [0.0, 1.0] between two bit sequences."""
    if len(a) != len(b):
        raise ValueError("Bit sequences must have equal length")
    if not a:
        return 0.0
    diff = sum(x ^ y for x, y in zip(a, b))
    return diff / len(a)


def uniformity(bits: Sequence[int]) -> float:
    """Fraction of 1-bits in [0.0, 1.0] (ideal = 0.5)."""
    if not bits:
        return 0.0
    return sum(bits) / len(bits)


def min_entropy_per_bit(p_one: float) -> float:
    """Min-entropy H_inf = -log2(max(p, 1-p)) in bits per bit."""
    p_max = max(p_one, 1.0 - p_one)
    if p_max <= 0.0:
        return 0.0
    return -math.log2(p_max)


def intra_chip_hd(captures: Sequence[Sequence[int]]) -> float:
    """Average pairwise normalized Hamming distance across power cycles of one chip."""
    if len(captures) < 2:
        raise ValueError("Need at least 2 captures for intra-chip HD")
    total = 0.0
    count = 0
    for i in range(len(captures)):
        for j in range(i + 1, len(captures)):
            total += hamming_distance(captures[i], captures[j])
            count += 1
    return total / count


def inter_chip_hd(chip_references: Sequence[Sequence[int]]) -> float:
    """Average pairwise normalized Hamming distance across distinct chips."""
    if len(chip_references) < 2:
        raise ValueError("Need at least 2 chips for inter-chip HD")
    total = 0.0
    count = 0
    for i in range(len(chip_references)):
        for j in range(i + 1, len(chip_references)):
            total += hamming_distance(chip_references[i], chip_references[j])
            count += 1
    return total / count


def compute_stability_mask(captures: Sequence[Sequence[int]]) -> tuple[list[int], list[int]]:
    """Return (reference_bits, stable_mask) where stable_mask[i] == 1 iff bit i never flipped."""
    if not captures:
        raise ValueError("Need at least 1 capture")
    n = len(captures[0])
    ref: list[int] = []
    mask: list[int] = []
    for i in range(n):
        col = [c[i] for c in captures]
        if all(b == col[0] for b in col):
            ref.append(col[0])
            mask.append(1)
        else:
            ref.append(1 if sum(col) > len(col) / 2 else 0)
            mask.append(0)
    return ref, mask
