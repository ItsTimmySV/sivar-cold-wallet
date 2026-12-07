# Sivar Cold Wallet — Open-Source ESP32 Firmware

> **Language:** English | [Leer en Español (README.es.md)](./README.es.md)

100% open-source firmware that turns off-the-shelf **ESP32** boards into a **multi-chain cold hardware wallet** supporting **Bitcoin (Native SegWit / PSBT)**, **EVM chains**, **Solana (SOL + SPL)**, and **XRP Ledger (XRP + RLUSD)** — with on-device transaction parsing, anti-blind-signing protection, and zero Wi-Fi connectivity.

> **Disclaimer:** Sivar Cold Wallet is non-custodial open-source software. Private keys never leave the ESP32 microcontroller, and this firmware has not yet undergone a formal third-party security audit. Always back up your 12-word BIP-39 recovery phrase **and your mandatory BIP-39 Passphrase (min. 8 characters)** offline on paper or steel, and use at your own risk.

---

## Ecosystem

- **Open-Source Web Signer:** [signer.sivarexchange.com](https://signer.sivarexchange.com) — source code in [ItsTimmySV/sivar-signer](https://github.com/ItsTimmySV/sivar-signer)
- **Android Companion App:** **Sivar Cold** (Watch-Only portfolio + BLE/USB signing)
- **Non-Custodial Swaps & Bridges:** Connects directly to [sivarexchange.com](https://sivarexchange.com) for KYC-free, non-custodial swaps, bridges, and private transfers while keeping your keys cold on the ESP32.

---

## Supported Networks & Standards

- **Bitcoin (BTC):** Native SegWit (`BIP-84`, `m/84'/0'/0'`), **PSBT** signing with on-screen `BTC` amount, approximate `~$USD` value, network `Fee` (with high-fee warning), and destination address verification.
- **EVM Chains:** Ethereum, Base, Arbitrum, Polygon, Optimism, and BNB Smart Chain (`BIP-44`, `m/44'/60'/0'/0/0`, EIP-55 checksum, EIP-1559 Type 2). Supports native assets plus verified official **USDC** and **USDT** ERC-20 contracts.
- **Solana (SOL):** `SLIP-0010 Ed25519` (`m/44'/501'/0'/0'`, Phantom/Ledger standard). Supports native **SOL** and **USDC / USDT** SPL tokens with on-chip **SHA-256 PDA cryptographic verification** of the recipient's real wallet address.
- **XRP Ledger (XRP + RLUSD):** `BIP-44 secp256k1` (`m/44'/144'/0'/0/0`, classic `r...` addresses). Supports native **XRP**, official **RLUSD** (`rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De`) payments with optional Destination Tag, and 1-tap `TrustSet` activation with strict canonical binary parsing on-chip.

---

## Supported Boards, Displays & Firmware Versions

This repository provides **two UI versions** sharing the exact same cryptography and security model:

| UI Version | Folders | Notes |
| :--- | :--- | :--- |
| **UI v2 (Recommended)** | `firmware/lilygo-tdisplay-ui2/` and `firmware/esp32-oled-ui2/` | Modern hardware-wallet interface with vector icons, organized **Receive / Select Asset** (`BTC`, `EVM`, `SOL`, `XRP`) and **Settings** (`ES/EN` language, 12 words, wipe wallet) submenus, and dedicated `DESBLOQUEAR SOL` prompt. |
| **UI v1 (Classic / Stable)** | `firmware/lilygo-tdisplay-v1/` and `firmware/esp32-oled-v1/` | Original minimalist interface, battle-tested. |

### Hardware Compatibility Matrix

| Board | Display | Portable Battery | Firmware Folder | `arduino-cli` FQBN |
| :--- | :--- | :--- | :--- | :--- |
| **LilyGO TTGO T-Display** *(Recommended)* | 1.14" IPS Color (`240×135`, ST7789 built-in) | **Yes** (3.7V LiPo directly via JST 1.25mm + built-in TP4054 charger & ME6211 LDO) | `firmware/lilygo-tdisplay-ui2/` (or `v1`) | `esp32:esp32:esp32:PartitionScheme=huge_app` |
| **ESP32 Classic** (WROOM-32 / Ideaspark OLED) | 0.96" OLED (`128×64`, SSD1306 I2C) | USB / 5V only *(boards with AMS1117 regulator cannot boot directly from a single 3.7V LiPo)* | `firmware/esp32-oled-ui2/` (or `v1`) | `esp32:esp32:esp32:PartitionScheme=huge_app` |
| **ESP32-S3** (DevKit / N16R8) | 0.96" OLED (`128×64`, SSD1306 I2C external) | Board-dependent / USB | `firmware/esp32-oled-ui2/` (or `v1`) | `esp32:esp32:esp32s3:PartitionScheme=huge_app` |

### Pinout Overview

- **LilyGO TTGO T-Display:** All built-in — ST7789 SPI display, **Up Button** (`GPIO 35`: move / hold = OK), **Down Button** (`GPIO 0`: back / hold = deep sleep), battery ADC (`GPIO 34` / `GPIO 14`).
- **ESP32 Classic + OLED SSD1306:** I2C OLED (`SDA`/`SCL` integrated on Ideaspark or standard `GPIO 21`/`22`), **Button 1** (`BOOT` / `GPIO 0`), optional **Button 2** for back navigation.
- **ESP32-S3 + OLED SSD1306:** I2C OLED (`SDA`/`SCL` configured in sketch) + **Button 1** (`BOOT` / `GPIO 0`) + optional **Button 2**.

---

## How It Works

1. **100% Offline Seed Generation:** Create a 12-word BIP-39 wallet using the ESP32 hardware TRNG, **physical D6 dice rolls**, or import an existing mnemonic directly via the physical buttons.
2. **Encrypted NVS Storage:** The mnemonic is encrypted in flash using **AES-256-CTR + HMAC-SHA256 (Encrypt-then-MAC)** with keys derived from your **6-digit PIN** via **600,000 iterations of PBKDF2-HMAC-SHA256** (~3.5 s per attempt to slow down brute-force attacks).
3. **Watch-Only Companion Mode:** Export only public keys/addresses (`zpub`, `0x...`, Solana, `r...` XRP) via QR or BLE after explicit physical approval (**`AUTH EXPORT 30s`**). The companion app never touches private keys.
4. **Verified Cold Signing:**
   - The companion app builds an unsigned transaction and sends it over **BLE** or **USB Serial**.
   - The ESP32 parses the raw transaction on-chip and displays **amount, `~$USD` reference, fee, and destination address** on its own screen.
   - Only after physical button confirmation + PIN + **mandatory BIP-39 Passphrase** does the chip derive the key in RAM, sign, return the signature, and immediately **zeroize RAM (`mbedtls_platform_zeroize`)**.

---

## Security Architecture & Protections

- **No Wi-Fi:** Wi-Fi radio is never initialized; the device never connects to the internet.
- **Anti Blind-Signing:**
  - **Bitcoin:** Validates PSBT inputs, outputs, self-change, and warns on unusually high fees.
  - **EVM:** Allows only native transfers and verified official USDC/USDT ERC-20 contracts; rejects arbitrary unknown contract calls.
  - **Solana:** Allows only known system/SPL/ATA/ComputeBudget programs. For USDC/USDT, verifies on-chip via **SHA-256 PDA** that the displayed recipient wallet truly owns the destination ATA before displaying it.
  - **XRP Ledger:** Strict canonical binary parser allowing only native `XRP` / official `RLUSD` `Payment` transactions and official `RLUSD` `TrustSet` transactions; rejects unknown fields or arbitrary flags.
- **Mismatched Device Guard (`GET_FINGERPRINT`):** Exposes an 8-hex-char public fingerprint (`SHA256("SIVAR_FP:" + zpub)`) without leaking addresses or `zpub`. If you connect a different Sivar Cold device than the loaded Watch-Only wallet, signing is blocked automatically.
- **Export Privacy (`AUTH EXPORT 30s`):** Exporting `zpub`/accounts over BLE/USB requires holding the physical button explicitly while on the **Bluetooth** or **ZPUB QR** screen (30-second window).
- **Synchronized Cancellation (`CANCEL_TX`):** Closing a pending send in the app safely aborts the review/PIN screen on the ESP32 and wipes pending buffers in RAM (cannot sign or unlock anything).
- **Mandatory BIP-39 Passphrase (min. 8 characters):** Required when creating/importing a wallet and **never stored in flash**; entered on-the-fly on the device so a raw flash dump alone cannot derive your keys.

---

## Pros & Cons (Full Transparency)

### Pros
- **100% Open-Source & Auditable:** Inspect every line of code and compile your own binary from source.
- **Low-Cost Commodity Hardware:** Runs on widely available ESP32 boards (~$10–$20 USD).
- **True Multi-Chain on One Chip:** Bitcoin (BIP-84), 6 EVM networks, and Solana (SPL) with zero extra firmware apps.
- **Standard BIP-39 Recovery:** Fully compatible with Sparrow, Electrum, MetaMask, Phantom, Ledger, or Trezor using your 12 words + Passphrase.
- **Verifiable Dice Entropy (D6):** Generate your own randomness physically without blindly trusting the chip's RNG.

### Cons & Real Limitations
- **No Dedicated Secure Element (EAL5+/EAL6+):** The ESP32 is a general-purpose MCU. While flash is encrypted with **AES-256-CTR + HMAC-SHA256** + 600,000 PBKDF2 rounds, a sophisticated attacker with prolonged physical access and lab hardware could dump flash and attempt to brute-force a weak PIN. **Built-in mitigation:** Sivar Cold **enforces a mandatory BIP-39 Passphrase (minimum 8 characters)** that is never stored on the chip, so a flash dump alone cannot recover your real wallet. See [SECURITY.md](./SECURITY.md) for the full threat model and CI fuzzing tests.
- **No Formal Third-Party Audit Yet:** Open for community review, but not yet formally audited by an external security firm.
- **No Arbitrary Smart Contracts (DeFi):** By design (anti-blind-signing), only direct transfers of BTC, native EVM assets, SOL, and verified USDC/USDT are supported.
- **Initial USB Flash Required** if building your own DIY board.

---

## Build & Flash (`arduino-cli`)

### Requirements
- [Arduino CLI](https://arduino.github.io/arduino-cli/) or Arduino IDE 2.x
- `esp32:esp32` core (v3.x)
- Libraries: `uBitcoin`, `Adafruit GFX`, `Adafruit ST7735 and ST7789` (LilyGO), `Adafruit SSD1306` (OLED), `QRCode`.

### LilyGO TTGO T-Display (UI v2)
```bash
arduino-cli compile --fqbn esp32:esp32:esp32:PartitionScheme=huge_app firmware/lilygo-tdisplay-ui2
arduino-cli upload -p /dev/ttyACM0 --fqbn esp32:esp32:esp32:PartitionScheme=huge_app firmware/lilygo-tdisplay-ui2
```

### ESP32 Classic OLED (UI v2)
```bash
arduino-cli compile --fqbn esp32:esp32:esp32:PartitionScheme=huge_app firmware/esp32-oled-ui2
arduino-cli upload -p /dev/ttyUSB0 --fqbn esp32:esp32:esp32:PartitionScheme=huge_app firmware/esp32-oled-ui2
```

### ESP32-S3 OLED (UI v2)
```bash
arduino-cli compile --fqbn esp32:esp32:esp32s3:PartitionScheme=huge_app firmware/esp32-oled-ui2
arduino-cli upload -p /dev/ttyACM0 --fqbn esp32:esp32:esp32s3:PartitionScheme=huge_app firmware/esp32-oled-ui2
```

---

## License

Released under the **MIT License** — see [LICENSE](./LICENSE).
