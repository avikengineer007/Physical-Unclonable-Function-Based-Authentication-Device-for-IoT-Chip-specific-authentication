# PUF-Based Chip-Specific Authentication Device for IoT

Each IoT device derives a unique Ed25519 identity key transiently from its own uninitialised SRAM power-up state (SRAM PUF) and public helper data, signs a server challenge `(nonce, device_id, context)`, and wipes the key from RAM immediately after use. The secret is never stored in Flash or transmitted.

## Project Structure
- [docs/PHASE1_FEASIBILITY_THREAT_MODEL_BOM.md](docs/PHASE1_FEASIBILITY_THREAT_MODEL_BOM.md) — Hardware feasibility (STM32F411 vs ESP32), threat model, and INR BOM.
- [docs/EVALUATION_REPORT.md](docs/EVALUATION_REPORT.md) — Software test results and hardware evaluation template.
- [firmware/stm32f411_puf_capture/](firmware/stm32f411_puf_capture/) — Bare-metal STM32F411 linker script (`.puf_sram NOLOAD`) and UART1 SRAM capture firmware.
- [host/puf_analysis.py](host/puf_analysis.py) — Serial frame parser, uniformity, intra/inter-chip Hamming distance, min-entropy, and stability mask.
- [crypto/fuzzy_extractor.py](crypto/fuzzy_extractor.py) — Code-offset fuzzy extractor (repetition code + HKDF-SHA256) with helper-data integrity check and RAM wiping.
- [crypto/device_auth.py](crypto/device_auth.py) — Ed25519 key derivation, challenge signing, and verification.
- [server/app.py](server/app.py) — FastAPI authentication server (`/enrol`, `/revoke`, `/challenge`, `/verify`, `/audit`) with rate limiting and audit logging.
- [tests/](tests/) — Automated unit, protocol, and attack simulation tests.

## Running Tests
```bash
python -m pytest -v
```

## Running the Server (with TLS)
```bash
uvicorn server.app:app --host 0.0.0.0 --port 8443 --ssl-keyfile key.pem --ssl-certfile cert.pem
```
