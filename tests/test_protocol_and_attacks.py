"""End-to-end protocol and attack simulation tests."""

import random
from fastapi.testclient import TestClient

from crypto.device_auth import derive_public_key_bytes, sign_challenge
from crypto.fuzzy_extractor import enrol, wipe_bytearray
from server.app import app, state


def _reset_server(rate_limit: int = 30) -> TestClient:
    state.devices.clear()
    state.nonces.clear()
    state.rate_hits.clear()
    state.audit_log.clear()
    state.rate_limit_per_min = rate_limit
    return TestClient(app)


def test_full_auth_and_attack_suite():
    client = _reset_server()
    rng = random.Random(2026)
    n_bits = 4096
    chip_a_sram = [rng.randint(0, 1) for _ in range(n_bits)]
    chip_b_sram = [rng.randint(0, 1) for _ in range(n_bits)]
    mask = [1] * n_bits

    # 1. Enrol Chip A
    seed_a, helper_a = enrol(mask, chip_a_sram, repetition=7, key_bits=256)
    pub_a = derive_public_key_bytes(seed_a)
    wipe_bytearray(seed_a)

    r = client.post(
        "/enrol",
        json={
            "device_id": "stm32-01",
            "public_key_hex": pub_a.hex(),
            "helper_mac_hex": helper_a.mac.hex(),
        },
    )
    assert r.status_code == 200

    # 2. Valid challenge-response with 5% noisy SRAM
    noisy_a = list(chip_a_sram)
    for idx in rng.sample(range(n_bits), int(0.05 * n_bits)):
        noisy_a[idx] ^= 1

    ch = client.post("/challenge", json={"device_id": "stm32-01"}).json()
    nonce = bytes.fromhex(ch["nonce_hex"])
    sig = sign_challenge(noisy_a, helper_a, nonce, "stm32-01", "boot-v1")

    vr = client.post(
        "/verify",
        json={
            "device_id": "stm32-01",
            "nonce_hex": ch["nonce_hex"],
            "context": "boot-v1",
            "signature_hex": sig.hex(),
        },
    )
    assert vr.status_code == 200
    assert vr.json()["authenticated"] is True

    # 3. Replay Attack: reuse same nonce -> 401
    replay = client.post(
        "/verify",
        json={
            "device_id": "stm32-01",
            "nonce_hex": ch["nonce_hex"],
            "context": "boot-v1",
            "signature_hex": sig.hex(),
        },
    )
    assert replay.status_code == 401

    # 4. Clone Attempt: Chip B uses Chip A's helper data -> 401
    ch2 = client.post("/challenge", json={"device_id": "stm32-01"}).json()
    sig_clone = sign_challenge(chip_b_sram, helper_a, bytes.fromhex(ch2["nonce_hex"]), "stm32-01", "boot-v1")
    clone_resp = client.post(
        "/verify",
        json={
            "device_id": "stm32-01",
            "nonce_hex": ch2["nonce_hex"],
            "context": "boot-v1",
            "signature_hex": sig_clone.hex(),
        },
    )
    assert clone_resp.status_code == 401

    # 5. Revocation -> 403
    assert client.post("/revoke", json={"device_id": "stm32-01"}).status_code == 200
    assert client.post("/challenge", json={"device_id": "stm32-01"}).status_code == 403


def test_rate_limiting():
    client = _reset_server(rate_limit=3)
    rng = random.Random(99)
    sram = [rng.randint(0, 1) for _ in range(2048)]
    seed, helper = enrol([1] * 2048, sram, repetition=7, key_bits=256)
    pub = derive_public_key_bytes(seed)
    wipe_bytearray(seed)
    client.post("/enrol", json={"device_id": "stm32-02", "public_key_hex": pub.hex(), "helper_mac_hex": helper.mac.hex()})

    for _ in range(3):
        assert client.post("/challenge", json={"device_id": "stm32-02"}).status_code == 200
    assert client.post("/challenge", json={"device_id": "stm32-02"}).status_code == 429
