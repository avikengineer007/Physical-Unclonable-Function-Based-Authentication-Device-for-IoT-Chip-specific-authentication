"""Unit tests for the Code-Offset Fuzzy Extractor."""

import random
import pytest

from crypto.fuzzy_extractor import (
    HelperData,
    enrol,
    estimate_remaining_entropy,
    reconstruct,
    wipe_bytearray,
)


def test_enrol_and_reconstruct_with_noise():
    rng = random.Random(42)
    n_bits = 4096
    ref_bits = [rng.randint(0, 1) for _ in range(n_bits)]
    mask = [1] * n_bits

    key_enrol, helper = enrol(mask, ref_bits, repetition=7, key_bits=256)

    # Flip 5% of bits (well within R=7 tolerance of up to 3 errors per 7-bit block)
    noisy = list(ref_bits)
    for idx in rng.sample(range(n_bits), int(0.05 * n_bits)):
        noisy[idx] ^= 1

    key_rec = reconstruct(noisy, helper)
    assert bytes(key_rec) == bytes(key_enrol)

    wipe_bytearray(key_enrol)
    wipe_bytearray(key_rec)
    assert all(b == 0 for b in key_enrol)


def test_wrong_chip_fails_to_derive_same_key():
    rng = random.Random(101)
    n_bits = 4096
    chip_a = [rng.randint(0, 1) for _ in range(n_bits)]
    chip_b = [rng.randint(0, 1) for _ in range(n_bits)]
    mask = [1] * n_bits

    key_a, helper_a = enrol(mask, chip_a, repetition=7, key_bits=256)
    key_b = reconstruct(chip_b, helper_a)
    assert bytes(key_b) != bytes(key_a)


def test_tampered_helper_data_rejected():
    rng = random.Random(7)
    n_bits = 2048
    bits = [rng.randint(0, 1) for _ in range(n_bits)]
    mask = [1] * n_bits

    _, helper = enrol(mask, bits, repetition=7, key_bits=256)
    tampered_offset = bytes([helper.offset[0] ^ 0xFF]) + helper.offset[1:]
    tampered = HelperData(
        mask=helper.mask,
        offset=tampered_offset,
        salt=helper.salt,
        repetition=helper.repetition,
        key_bits=helper.key_bits,
        mac=helper.mac,
    )
    with pytest.raises(ValueError, match="tampered"):
        reconstruct(bits, tampered)


def test_entropy_estimation():
    rem = estimate_remaining_entropy(stable_bits_count=1792, repetition=7, min_entropy_per_bit=0.95)
    assert abs(rem - 243.2) < 1e-6
