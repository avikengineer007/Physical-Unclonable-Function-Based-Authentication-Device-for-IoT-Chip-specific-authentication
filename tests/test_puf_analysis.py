"""Unit tests for SRAM PUF framing and analysis metrics (synthetic test vectors)."""

import struct
import zlib

from host.puf_analysis import (
    bytes_to_bits,
    compute_stability_mask,
    hamming_distance,
    inter_chip_hd,
    intra_chip_hd,
    min_entropy_per_bit,
    parse_puf_frame,
    uniformity,
)


def test_parse_puf_frame_roundtrip():
    payload = b"\xAA\x55\x0F\xF0"
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    frame = b"PUF0" + struct.pack("<H", len(payload)) + payload + struct.pack("<I", crc)
    assert parse_puf_frame(frame) == payload


def test_uniformity_and_min_entropy():
    bits = bytes_to_bits(b"\xAA\x55")  # 50% ones
    assert uniformity(bits) == 0.5
    assert abs(min_entropy_per_bit(0.5) - 1.0) < 1e-9
    assert min_entropy_per_bit(0.75) < 0.5


def test_intra_and_inter_chip_hd():
    c1 = [1, 0, 1, 0, 1, 0, 1, 0]
    c2 = [1, 0, 1, 0, 1, 0, 1, 1]  # 1/8 = 0.125 flip
    assert abs(intra_chip_hd([c1, c2]) - 0.125) < 1e-9

    chip_a = [1, 0, 1, 0, 1, 0, 1, 0]
    chip_b = [0, 1, 0, 1, 1, 0, 1, 0]  # 4/8 = 0.50
    assert abs(inter_chip_hd([chip_a, chip_b]) - 0.5) < 1e-9


def test_stability_mask():
    c1 = [1, 0, 1, 0]
    c2 = [1, 1, 1, 0]
    ref, mask = compute_stability_mask([c1, c2])
    assert mask == [1, 0, 1, 1]
    assert ref[0] == 1 and ref[2] == 1 and ref[3] == 0
