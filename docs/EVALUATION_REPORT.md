# Evaluation Report

> **Important:** No physical STM32F411 hardware is connected in this environment. All automated tests below use synthetic test vectors to verify the **cryptographic pipeline, fuzzy extractor, and authentication server**. **Simulated PUF data is never presented as hardware results.**

## 1. Verified Software & Cryptographic Test Results
Ran `python -m pytest -v` (10 passed, 0 failed):
- `tests/test_puf_analysis.py` (4/4 passed):
  - Framed SRAM dump parsing & CRC32 verification.
  - Uniformity & min-entropy calculation.
  - Intra-chip and inter-chip Hamming distance metrics.
  - Bit-stability mask generation.
- `tests/test_fuzzy_extractor.py` (4/4 passed):
  - Enrolment and noisy reconstruction (5% bit-flip noise with $R=7$ repetition code + HKDF-SHA256).
  - Wrong-chip rejection (different SRAM pattern derives different key).
  - Tampered helper-data rejection (integrity MAC check).
  - Remaining min-entropy estimation after helper-data leakage.
- `tests/test_protocol_and_attacks.py` (2/2 passed):
  - End-to-end enrolment, challenge, Ed25519 signing, RAM wiping, and verification.
  - Replay attack rejection (HTTP 401).
  - Clone attempt rejection (HTTP 401).
  - Device revocation enforcement (HTTP 403).
  - Per-device rate limiting (HTTP 429).

## 2. Physical Hardware Evaluation (Pending Physical Boards)
Once 5× STM32F411CEU6 ("Black Pill") boards are connected with the MOSFET power-off cycling rig, record the following metrics across real power-off cycles ($V_{DD} = 0\text{ V}$):

| Metric | Target / Ideal | Board 1 | Board 2 | Board 3 | Board 4 | Board 5 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Uniformity (% of 1s) | ~50% | *Pending* | *Pending* | *Pending* | *Pending* | *Pending* |
| Intra-Chip HD (Reliability) | < 10% | *Pending* | *Pending* | *Pending* | *Pending* | *Pending* |
| Inter-Chip HD (Uniqueness) | ~50% | *Pending* | *Pending* | *Pending* | *Pending* | *Pending* |
| Key Failure Rate (KFR) | $< 10^{-6}$ | *Pending* | *Pending* | *Pending* | *Pending* | *Pending* |
| Auth Latency (ms) | < 100 ms | *Pending* | *Pending* | *Pending* | *Pending* | *Pending* |
| Temp / Voltage Range | 0–60 °C, 3.0–3.6 V | *Pending* | *Pending* | *Pending* | *Pending* | *Pending* |
