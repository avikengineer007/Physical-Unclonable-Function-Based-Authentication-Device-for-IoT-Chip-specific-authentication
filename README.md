# Physical-Unclonable-Function-Based-Authentication-Device-for-IoT-Chip-specific-authentication
Chip-specific IoT device authentication using an STM32 SRAM PUF. Derives transient Ed25519 keys from uninitialised SRAM via a BCH/repetition fuzzy extractor and HKDF—secrets are never stored or transmitted. Includes UART SRAM capture, PUF metrics analysis, TLS/FastAPI auth server, and attack tests.
