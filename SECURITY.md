# Security Policy & Threat Model — Sivar Cold Wallet

Sivar Cold Wallet is an open-source, non-custodial multi-chain hardware wallet firmware for ESP32 boards. We believe in **full transparency** regarding what is protected today, what is not yet mitigated in hardware, and how anyone can audit, test, and verify our code.

---

## 1. Cryptographic Primitives (Verified in Firmware)

| Component | Implementation |
| :--- | :--- |
| **Seed & Entropy** | 12-word BIP-39 generated via ESP32 hardware TRNG (`esp_fill_random` + 128-byte warmup) or **physical D6 dice rolls** (verifiable human entropy). |
| **Mandatory Passphrase** | BIP-39 Passphrase (minimum 8 characters) **required** at wallet creation/import; **never written to flash** — lives only in RAM during derivation/signing and is zeroized immediately after. |
| **NVS Flash Encryption** | **AES-256-CTR + HMAC-SHA256 (Encrypt-then-MAC)** with random salt & IV, keyed via **600,000 iterations of PBKDF2-HMAC-SHA256** from the 6-digit PIN. |
| **Brute-Force Lockout** | Persistent attempt counter in NVS: **5 consecutive failed PIN attempts** trigger full NVS wipe (`clearWalletFromNVS()`). |
| **RAM Hygiene** | Fixed-size buffers (`char[]`, `uint8_t[]`) zeroized with `mbedtls_platform_zeroize` / `secureZero` / `pk.wipe()` immediately after signing. |
| **Derivations** | Bitcoin Native SegWit `BIP-84` (`m/84'/0'/0'`), EVM `BIP-44` (`m/44'/60'/0'/0/0`), Solana `SLIP-0010 Ed25519` (`m/44'/501'/0'/0'`), XRP Ledger `BIP-44 secp256k1` (`m/44'/144'/0'/0/0`). |
| **Anti Blind-Signing** | On-chip transaction parsers in [`sivar_multichain.h`](./firmware/lilygo-tdisplay-ui2/sivar_multichain.h) reject unknown EVM contracts, unknown Solana programs (with on-chip SHA-256 PDA verification for USDC/USDT), and unknown XRPL fields/issuers/flags (only native XRP, official RLUSD `Payment`, and official RLUSD `TrustSet`). |

---

## 2. Honest Threat Model

### What IS protected
- **Remote / Internet Attacks:** Wi-Fi radio is never initialized. Private keys never leave the ESP32.
- **Compromised Companion App / Web Signer:** Unsigned transactions are parsed from raw bytes on the ESP32 itself. Always verify **asset, amount, fee, and destination address** on the ESP32 screen before pressing the physical confirmation button.
- **Casual Theft / Flash Dump (with Strong Passphrase):** Even if an attacker dumps raw NVS flash and brute-forces the 6-digit PIN on a GPU cluster, the recovered 12 words without your mandatory BIP-39 Passphrase yield an empty decoy wallet.
- **Accidental Wrong-Device Signing:** `GET_FINGERPRINT` (`SHA256("SIVAR_FP:" + zpub)`) blocks signing if a different device is connected.
- **Unauthorized Address/ZPUB Leakage:** Exporting public keys over BLE/USB requires explicit physical button approval (`AUTH EXPORT 30s`).

### Known Hardware Limitations (Current DIY ESP32 Architecture)
- **No Secure Boot v2 / Flash Encryption eFuses (yet):** On stock Arduino-ESP32 builds, an attacker with prolonged physical access ("Evil Maid") could re-flash malicious firmware onto the ESP32 to capture your PIN/Passphrase on next unlock. **Mitigation roadmap:** ESP-IDF production builds on ESP32-S3 with Secure Boot v2 + XTS-AES Flash Encryption.
- **No Dedicated Secure Element (EAL5+/EAL6+):** Commodity ESP32 MCUs are not hardened against advanced physical fault-injection / voltage-glitching attacks in a hardware lab.
- **No Formal Third-Party Audit Yet:** The codebase is open for community audit and continuously tested via automated unit tests + libFuzzer CI (see below), but has not yet undergone a paid third-party audit.

---

## 3. Automated Testing & Fuzzing (`tests/`)

Every push and pull request runs automated **AddressSanitizer + UndefinedBehaviorSanitizer (`-fsanitize=address,undefined`)** tests and **libFuzzer** campaigns against the on-chip parsers (`parseEvmEip1559Unsigned`, `parseSolanaMessage`, `verifySolanaAtaOwner`, `parseXrpTx`).

Run locally on Linux/macOS (`g++` or `clang++` + OpenSSL `libcrypto`):

```bash
# 1. Unit tests with ASan + UBSan
g++ -std=c++17 -O1 -g -Wall -Wextra -fsanitize=address,undefined \
  -Itests/mbedtls_shim -Ifirmware/lilygo-tdisplay-ui2 \
  tests/test_parsers.cpp -lcrypto -o /tmp/test_parsers
/tmp/test_parsers

# 2. libFuzzer campaign (requires clang++)
clang++ -std=c++17 -O1 -g -fsanitize=fuzzer,address,undefined \
  -Itests/mbedtls_shim -Ifirmware/lilygo-tdisplay-ui2 \
  tests/fuzz_parsers.cpp -lcrypto -o /tmp/fuzz_parsers
/tmp/fuzz_parsers -max_total_time=15
```

---

## 4. Verifying Official Releases

Official precompiled firmware releases include `SHA256SUMS.txt` (and optional `.asc` detached GPG signatures). Before flashing any downloaded binary, verify its checksum:

```bash
sha256sum -c SHA256SUMS.txt
```

Or compile directly from source with `arduino-cli` following the instructions in [README.md](./README.md).

---

## 5. Reporting a Vulnerability

If you discover a security vulnerability in the firmware, cryptographic parsers, or companion protocol:

1. **Do NOT open a public GitHub issue** with exploit details.
2. Report privately via **GitHub Security Advisories** ("Security" tab -> "Report a vulnerability" in this repository) or contact the maintainer directly via [sivarexchange.com](https://sivarexchange.com).
3. Include affected firmware version, reproduction steps or malformed transaction payload (hex), and expected vs. actual behavior.
