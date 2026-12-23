# Phase 1: Feasibility Check, Threat Model, and Bill of Materials (INR)

## 1. Hardware & Boot-Code Feasibility Check (SRAM PUF)

### Goal
Derive a chip-specific secret from the power-up state of uninitialised SRAM without ever storing or transmitting the secret.

### Candidate 1: STM32F411CEU6 ("Black Pill") / STM32F401CCU6 — **RECOMMENDED**
- **Does it expose uninitialised SRAM?** **Yes.**
  - On STM32F4xx (ARM Cortex-M4), hardware reset does **not** zero-initialise SRAM.
  - The standard `Reset_Handler` in `startup_stm32f4xx.s` only copies `.data` from Flash to SRAM and zero-fills `.bss`.
  - By defining a dedicated `NOLOAD` linker section (e.g., `.puf_sram (NOLOAD)`) in SRAM (e.g., 4 KB–8 KB at a fixed address) and reading it **before** any heap/stack/BSS usage—or right at the start of `Reset_Handler`—we capture the raw, uninitialised power-up SRAM state.
- **Caveats:**
  - **Soft resets (`NVIC_SystemReset()`) do NOT clear SRAM.** Real power-off cycles ($V_{DD} = 0\text{ V}$ for sufficient discharge time, typically 100–500 ms with a bleed resistor) are mandatory.
  - **Debug port (SWD):** If SWD is left unlocked, an attacker can halt the CPU and read SRAM directly. Production deployment requires Readout Protection (RDP Level 2) or disabling SWD, though development uses SWD.

### Candidate 2: ESP32 (ESP32-WROOM-32) — **SECONDARY / CAVEAT**
- **Does it expose uninitialised SRAM?** **Partially, with caveats.**
  - The ESP32 **ROM bootloader** (first-stage, immutable) runs before user code and uses portions of internal DRAM/IRAM for its own stack, data, and peripheral buffers.
  - Additionally, ESP-IDF's second-stage bootloader and `call_start_cpu0` zero-initialise `.bss` and initialise the heap.
  - **Workaround:** ESP32 has **RTC Slow Memory (8 KB)**, which is not zeroed by the ROM bootloader on cold boot if marked `RTC_NOINIT_ATTR`, or specific DRAM regions if captured via a custom bootloader hook. However, ROM bootloader side-effects make ESP32 less clean than STM32F4 for a pure SRAM PUF study.
- **Recommendation:** Start with **STM32F411CEU6 (Black Pill)** as the primary platform. Optionally add ESP32-WROOM-32 later for cross-architecture comparison.

---

## 2. Threat Model

### Assets
1. **Device Identity Private Key ($sk_{dev}$):** Derived transiently from SRAM PUF + public helper data; wiped from RAM immediately after signing.
2. **SRAM PUF Physical State:** Intrinsic manufacturing variation in SRAM cells.
3. **Public Helper Data ($W$):** Stored in Flash (or sent by server); must not leak sufficient entropy to reconstruct $sk_{dev}$.
4. **Server Enrolment Database:** Maps `device_id` $\rightarrow$ `(public_key, status, helper_data_hash)`.

### Adversaries & Attack Vectors

| Threat | Description | Mitigation in This Design |
| :--- | :--- | :--- |
| **Replay Attack** | Attacker captures a valid `(device_id, nonce, signature)` and replays it. | Server issues a fresh, cryptographically random 128-bit+ single-use `nonce` with short TTL; marks nonce as consumed upon verification. |
| **Cloning (Software/Key Extraction)** | Attacker copies Flash/firmware from Device A to Device B. | Device B has a different SRAM PUF power-up pattern, so reconstructing with Device A's helper data $W_A$ fails (or derives a completely different key), failing signature verification. |
| **Helper-Data Tampering** | Attacker modifies $W$ in Flash to bias key bits or cause DoS. | Helper data is integrity-checked (e.g., MAC/hash or authenticated against server record) or causes deterministic key-derivation failure (rejected by server). |
| **Enrolment / Revocation Abuse** | Attacker re-enrols a compromised ID or uses a revoked device. | Server enforces explicit enrolment state (`active`, `revoked`), rejects revoked IDs, and requires authenticated/admin-approved re-enrolment. |
| **Rate-Limiting / DoS** | Attacker floods challenge/verify endpoints. | Server enforces per-IP / per-device rate limiting and TLS. |

### Honest Limitations (Out-of-Scope for PUF Alone)
> **Important:** A PUF alone **does not** stop:
> 1. **Firmware Attacks:** If an attacker can flash malicious firmware or exploit a buffer overflow, they can read the derived key from RAM during the brief window it exists.
> 2. **Debug-Port Access (SWD/JTAG):** An unlocked debug port allows an attacker to dump SRAM or halt execution right after key derivation.
> 3. **Side-Channel Attacks:** Power analysis (DPA/SPA), electromagnetic (EM) emanations, or fault injection during fuzzy extraction or signing can leak key bits.
> 4. **Physical Probing / Laser Faults:** Invasive decapsulation and microprobing.

---

## 3. Bill of Materials (INR)

Estimated prices for Indian electronics suppliers (e.g., Robu.in, Evelta, Amazon.in, local markets):

| Item | Qty | Unit Price (INR) | Total (INR) | Purpose |
| :--- | :---: | :---: | :---: | :--- |
| STM32F411CEU6 "Black Pill" Dev Board | 5 | ₹480 | ₹2,400 | Primary SRAM PUF target (5 boards for inter-chip uniqueness) |
| ST-Link V2 USB Programmer (Clone) | 1 | ₹250 | ₹250 | Flashing & SWD debugging |
| USB-to-UART (CP2102 / FT232RL) | 1 | ₹150 | ₹150 | High-speed serial capture of raw SRAM dumps |
| N-Channel MOSFET (e.g. IRLZ44N) + 100 Ω bleed resistor | 2 | ₹40 | ₹80 | Automated real power-off cycling & $V_{DD}$ discharge |
| Breadboard + Jumper Wires | 1 | ₹200 | ₹200 | Prototyping & power-cycle rig |
| *Optional:* ESP32-WROOM-32 DevKit | 1 | ₹380 | ₹380 | Optional secondary comparison |
| **Total (Core)** | | | **₹3,080** | |
| **Total (With Optional ESP32)** | | | **₹3,460** | |
