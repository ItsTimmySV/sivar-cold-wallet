# Sivar Cold Wallet — Firmware Open-Source (ESP32)

> **Idioma:** Español | [Read in English (README.md)](./README.md)

Firmware 100% código abierto para convertir placas **ESP32** comerciales en una **hardware wallet fría (cold wallet) multi-chain** compatible con **Bitcoin (Native SegWit / PSBT)**, **redes EVM**, **Solana (SOL + SPL)** y **XRP Ledger (XRP + RLUSD)** — con parseo de transacciones en el propio chip, protección anti blind-signing y cero conexión Wi-Fi.

> **Aviso importante:** Este proyecto es software de código abierto sin custodia (*non-custodial*). Las llaves privadas nunca salen del microcontrolador ESP32, pero **aún no cuenta con una auditoría formal de terceros**. Respalda siempre tus 12 palabras BIP-39 **y tu Passphrase BIP-39 obligatoria (mínimo 8 caracteres)** en papel o metal, y úsalo bajo tu propia responsabilidad.

---

## Ecosistema

- **Firmador Web Open-Source:** [signer.sivarexchange.com](https://signer.sivarexchange.com) — código fuente en [ItsTimmySV/sivar-signer](https://github.com/ItsTimmySV/sivar-signer)
- **App Android:** **Sivar Cold** (portafolio Watch-Only + firma por BLE/USB)
- **Swaps y Bridges sin custodia:** Se conecta directamente a [sivarexchange.com](https://sivarexchange.com) para hacer swaps, bridges y envíos privados sin KYC y sin custodia, manteniendo tus llaves siempre frías en el ESP32.

---

## Redes y estándares soportados

- **Bitcoin (BTC):** Native SegWit (`BIP-84`, `m/84'/0'/0'`), firma de transacciones **PSBT** mostrando en pantalla el monto en `BTC`, equivalente aproximado en `~$USD`, `Fee` (con alerta de comisión alta) y dirección destino.
- **Redes EVM:** Ethereum, Base, Arbitrum, Polygon, Optimism y BNB Smart Chain (`BIP-44`, `m/44'/60'/0'/0/0`, EIP-55 checksum, EIP-1559 Type 2). Soporta activos nativos + contratos oficiales verificados de **USDC** y **USDT**.
- **Solana (SOL):** `SLIP-0010 Ed25519` (`m/44'/501'/0'/0'`, estándar Phantom/Ledger). Soporta **SOL** nativo y tokens SPL **USDC / USDT** con verificación criptográfica en chip (**SHA-256 PDA**) de la dirección real del destinatario.
- **XRP Ledger (XRP + RLUSD):** `BIP-44 secp256k1` (`m/44'/144'/0'/0/0`, direcciones clásicas `r...`). Soporta **XRP** nativo, envíos de **RLUSD** oficial (`rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De`) con Destination Tag opcional y activación de `TrustSet` en 1 toque con parseo binario canónico estricto en el chip.

---

## Placas, pantallas y qué firmware usar

El repositorio incluye **dos diseños de interfaz** con exactamente la misma criptografía y seguridad:

| Versión | Carpetas | Descripción |
| :--- | :--- | :--- |
| **UI v2 (Recomendada)** | `firmware/lilygo-tdisplay-ui2/` y `firmware/esp32-oled-ui2/` | Interfaz moderna con íconos vectoriales, submenús organizados **Recibir / Elegir Activo** (`BTC`, `EVM`, `SOL`, `XRP`) y **Ajustes** (idioma `ES/EN`, 12 palabras, borrar wallet), y pantalla dedicada `DESBLOQUEAR SOL`. |
| **UI v1 (Clásica / Estable)** | `firmware/lilygo-tdisplay-v1/` y `firmware/esp32-oled-v1/` | Interfaz clásica original, minimalista y probada. |

### Matriz de compatibilidad de hardware

| Placa | Pantalla | Batería portátil | Carpeta de firmware | FQBN (`arduino-cli`) |
| :--- | :--- | :--- | :--- | :--- |
| **LilyGO TTGO T-Display** *(Recomendada)* | IPS a color 1.14" (`240×135`, ST7789 integrada) | **Sí** (LiPo 3.7V directa en JST 1.25mm + cargador TP4054 y regulador ME6211 integrados) | `firmware/lilygo-tdisplay-ui2/` (o `v1`) | `esp32:esp32:esp32:PartitionScheme=huge_app` |
| **ESP32 Clásico** (WROOM-32 / Ideaspark OLED) | OLED 0.96" (`128×64`, SSD1306 I2C) | Solo USB / 5V *(placas con regulador AMS1117 no arrancan con 3.7V directo)* | `firmware/esp32-oled-ui2/` (o `v1`) | `esp32:esp32:esp32:PartitionScheme=huge_app` |
| **ESP32-S3** (DevKit / N16R8) | OLED 0.96" (`128×64`, SSD1306 I2C externa) | Según placa / USB | `firmware/esp32-oled-ui2/` (o `v1`) | `esp32:esp32:esp32s3:PartitionScheme=huge_app` |

### Conexiones / Pines de hardware

- **LilyGO TTGO T-Display:** Todo integrado — Pantalla ST7789 (SPI), **Botón Arriba** (`GPIO 35`: mover / mantener = OK), **Botón Abajo** (`GPIO 0`: atrás / mantener = dormir), lectura de batería (`GPIO 34` / `GPIO 14`).
- **ESP32 Clásico + OLED SSD1306:** I2C (`SDA`/`SCL` integrados en Ideaspark o estándar `GPIO 21`/`22`), **Botón 1** (`BOOT` / `GPIO 0`), **Botón 2 opcional** para retroceder.
- **ESP32-S3 + OLED SSD1306:** I2C (`SDA`/`SCL` configurados en el sketch) + **Botón 1** (`BOOT` / `GPIO 0`) + **Botón 2 opcional**.

---

## Cómo funciona

1. **Generación de semilla 100% offline:** Crea una semilla BIP-39 de 12 palabras con el generador de entropía de hardware (TRNG) del ESP32, **entropía física con dados (D6)**, o importa una semilla existente desde los botones físicos.
2. **Almacenamiento cifrado:** La semilla se cifra en NVS con **AES-256-CTR + HMAC-SHA256 (Encrypt-then-MAC)** usando claves derivadas de tu **PIN de 6 dígitos** con **600,000 iteraciones de PBKDF2-HMAC-SHA256** (~3.5 s por intento para frenar fuerza bruta).
3. **Modo Watch-Only:** Exportas solo llaves/direcciones públicas (`zpub`, `0x...`, Solana, `r...` XRP) por QR o BLE previa autorización física (**`AUTH EXPORT 30s`**). La app nunca ve tus llaves privadas.
4. **Firma fría verificada en pantalla:**
   - La app arma la transacción sin firmar y la envía por **BLE** o **USB Serial**.
   - El ESP32 la parsea desde cero en chip y muestra **monto, `~$USD`, `Fee` y dirección destino** en su pantalla.
   - Solo si confirmas físicamente con el botón, tu PIN y tu **Passphrase BIP-39 obligatoria**, deriva la llave en RAM, firma, devuelve únicamente la firma y **borra la RAM (`mbedtls_platform_zeroize`)** al instante.

---

## Arquitectura de seguridad y protecciones

- **Cero Wi-Fi:** El radio Wi-Fi permanece apagado; el dispositivo nunca se conecta a Internet.
- **Anti Blind-Signing (sin firmas a ciegas):**
  - **Bitcoin:** Valida inputs, outputs, cambio propio y alerta si el fee es anormalmente alto.
  - **EVM:** Solo permite envíos nativos y contratos oficiales verificados de USDC/USDT; rechaza llamadas arbitrarias desconocidas.
  - **Solana:** Solo permite programas conocidos (`System`, `SPL Token`, `ATA`, `ComputeBudget`). Para USDC/USDT verifica en chip con **SHA-256 PDA** que la billetera destino realmente sea dueña del ATA antes de mostrarla.
  - **XRP Ledger:** Parser binario canónico estricto que solo permite pagos `Payment` en `XRP` nativo o `RLUSD` oficial y transacciones `TrustSet` exclusivamente para `RLUSD`; rechaza campos desconocidos o flags arbitrarios.
- **Protección contra dispositivo equivocado (`GET_FINGERPRINT`):** Expone un fingerprint público de 8 caracteres hex (`SHA256("SIVAR_FP:" + zpub)`) sin exponer direcciones ni `zpub`. Si conectas otro Sivar Cold con otra wallet, la app bloquea la firma al instante.
- **Privacidad en exportación (`AUTH EXPORT 30s`):** Exportar `zpub`/cuentas por BLE/USB exige mantener presionado el botón físico específicamente dentro de **Bluetooth** o **ZPUB QR** (ventana de 30 s).
- **Cancelación sincronizada (`CANCEL_TX`):** Cancelar desde la app aborta la espera en el ESP32 y limpia los buffers en RAM (jamás puede firmar ni desbloquear nada).
- **Passphrase BIP-39 obligatoria (mín. 8 caracteres):** Requerida al crear o importar una billetera y **nunca almacenada en flash**; se introduce al vuelo en el dispositivo para que un volcado físico de la memoria no sirva por sí solo para derivar tus llaves.

---

## Ventajas y desventajas (transparencia total)

### Ventajas
- **100% Open-Source y auditable:** Cualquiera puede revisar el código y compilar su propio binario.
- **Bajo costo y hardware comercial:** Funciona en placas ESP32 accesibles (~$10–$20 USD).
- **Multi-chain real en un solo chip:** Bitcoin (BIP-84), 6 redes EVM y Solana (SPL) sin apps extra.
- **Estándar BIP-39 universal:** Recuperable en Sparrow, Electrum, MetaMask, Phantom, Ledger o Trezor con tus 12 palabras + Passphrase.
- **Entropía física con dados (D6):** Genera tu propia aleatoriedad sin depender del RNG del chip.

### Desventajas y limitaciones reales
- **Sin chip *Secure Element* dedicado (EAL5+/EAL6+):** El ESP32 es un microcontrolador de propósito general. Aunque la flash está cifrada con **AES-256-CTR + HMAC-SHA256** + 600,000 rondas PBKDF2, un atacante con acceso físico prolongado y equipo de laboratorio podría extraer la flash e intentar fuerza bruta sobre un PIN débil. **Mitigación integrada:** Sivar Cold **exige de forma obligatoria una Passphrase BIP-39 (mínimo 8 caracteres)** que nunca se guarda en el chip, por lo que extraer la flash por sí sola no permite recuperar tu billetera real. Consulta [SECURITY.md](./SECURITY.md) para ver el modelo de amenazas completo y los tests/fuzzers automáticos.
- **Sin auditoría externa formal todavía:** Abierto a revisión comunitaria, pero aún sin auditoría pagada de terceros.
- **Sin contratos inteligentes arbitrarios (DeFi):** Por diseño anti blind-signing, solo firma envíos directos de BTC, nativos EVM, SOL y USDC/USDT verificados.
- **Requiere flasheo inicial por USB** si armas tu propia placa DIY.

---

## Compilación y flasheo (`arduino-cli`)

### Requisitos
- [Arduino CLI](https://arduino.github.io/arduino-cli/) o Arduino IDE 2.x
- Core `esp32:esp32` (v3.x)
- Librerías: `uBitcoin`, `Adafruit GFX`, `Adafruit ST7735 and ST7789` (LilyGO), `Adafruit SSD1306` (OLED), `QRCode`.

### LilyGO TTGO T-Display (UI v2)
```bash
arduino-cli compile --fqbn esp32:esp32:esp32:PartitionScheme=huge_app firmware/lilygo-tdisplay-ui2
arduino-cli upload -p /dev/ttyACM0 --fqbn esp32:esp32:esp32:PartitionScheme=huge_app firmware/lilygo-tdisplay-ui2
```

### ESP32 Clásico OLED (UI v2)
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

## Licencia

Distribuido bajo licencia **MIT** — ver [LICENSE](./LICENSE).
