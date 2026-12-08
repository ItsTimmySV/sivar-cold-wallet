#define SIVAR_FW_VERSION "1.3.2"
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <Preferences.h>
#include <Bitcoin.h>
#include <Hash.h>
#include <PSBT.h>
#include <qrcode.h>
#include <mbedtls/sha256.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/aes.h>
#include <mbedtls/md.h>
#include <esp_timer.h>
#include <mbedtls/platform_util.h>
#include <BLEDevice.h>
#include <BLEServer.h>
#include <BLEUtils.h>
#include <BLE2902.h>
#include <nvs_flash.h>
#include "soc/soc.h"
#include "soc/rtc_cntl_reg.h"
#include "esp_bt.h"
#include <bootloader_random.h>
#include "sivar_multichain.h"

extern "C" {
#include <utility/trezor/ecdsa.h>
#include <utility/trezor/secp256k1.h>
#include <utility/trezor/bip39.h>
}

#define SCREEN_WIDTH 128
#define SCREEN_HEIGHT 64
#define BUTTON_PIN 0  // Botón 1 físico PRG/BOOT en GPIO 0 (Avanzar / Entrar)

#if defined(ARDUINO_ESP32S3_DEV)
#define OLED_SDA_PIN 8
#define OLED_SCL_PIN 9
#define BUTTON_2_PIN 10 // Botón 2 físico en GPIO 10 (Retroceder / Deshacer)
#else
#define OLED_SDA_PIN 21
#define OLED_SCL_PIN 22
#define BUTTON_2_PIN 4  // Botón 2 físico en GPIO 4 (Retroceder / Deshacer)
#endif

// UUIDs Nordic UART Service (Estándar Web Bluetooth)
#define BLE_SERVICE_UUID           "6E400001-B5A3-F393-E0A9-E50E24DCCA9E"
#define BLE_CHARACTERISTIC_UUID_RX "6E400002-B5A3-F393-E0A9-E50E24DCCA9E"
#define BLE_CHARACTERISTIC_UUID_TX "6E400003-B5A3-F393-E0A9-E50E24DCCA9E"

Adafruit_SSD1306 display(SCREEN_WIDTH, SCREEN_HEIGHT, &Wire, -1);
Preferences prefs;

// Estados del sistema
enum WalletState {
  STATE_NO_WALLET,
  STATE_DICE_ENTROPY,
  STATE_IMPORT_MNEMONIC,
  STATE_SHOW_INITIAL_MNEMONIC,
  STATE_NOTICE_PASSPHRASE,
  STATE_INPUT_PASSPHRASE,
  STATE_SET_PIN,
  STATE_READY_HOME,
  STATE_MENU_RECEIVE,
  STATE_SELECT_COIN,
  STATE_SHOW_ADDRESS,
  STATE_SHOW_ADDRESS_QR,
  STATE_SHOW_ZPUB_QR,
  STATE_SHOW_EVM_ADDR,
  STATE_SHOW_EVM_QR,
  STATE_SHOW_SOL_ADDR,
  STATE_SHOW_SOL_QR,
  STATE_SHOW_XRP_ADDR,
  STATE_SHOW_XRP_QR,
  STATE_PROMPT_BLE,
  STATE_BLE_WAITING,
  STATE_MENU_SETTINGS,
  STATE_SETTINGS_MENU,
  STATE_PROMPT_VIEW_SEED,
  STATE_INPUT_PIN_FOR_SEED,
  STATE_VIEW_SEED_AUTHORIZED,
  STATE_PROMPT_DELETE,
  STATE_CONFIRM_DELETE,
  STATE_PSBT_REVIEW,
  STATE_MC_TX_REVIEW,
  STATE_PSBT_SIGNED_SUCCESS
};

bool g_langEn = false;
int settingsMenuOption = 0;
static inline const char* tr(const char* es, const char* en) {
  return g_langEn ? en : es;
}
static void loadLangPref() {
  Preferences lp;
  lp.begin("sivar_cfg", true);
  g_langEn = lp.getBool("lang_en", false);
  lp.end();
}
static void saveLangPref(bool en) {
  g_langEn = en;
  Preferences lp;
  lp.begin("sivar_cfg", false);
  lp.putBool("lang_en", en);
  lp.end();
}

// Estado Multi-Chain (EVM: ETH/ARB/POL/BASE/OP/BSC + Solana SPL + XRP Ledger)
enum PendingSignType {
  SIGN_NONE = 0,
  SIGN_BTC_PSBT = 1,
  SIGN_EVM_TX = 2,
  SIGN_SOL_TX = 3,
  SIGN_INIT_MC = 4,
  SIGN_SOL_UNLOCK = 5,
  SIGN_XRP_TX = 6
};

String currentEvmAddress = "";
String currentSolAddress = "";
String currentXrpAddress = "";
PendingSignType g_pendingSignType = SIGN_NONE;
uint8_t g_pendingRawTx[1024];
size_t g_pendingRawTxLen = 0;
SivarMC::ParsedEvmTx g_parsedEvmTx;
SivarMC::ParsedSolTx g_parsedSolTx;
SivarMC::ParsedXrpTx g_parsedXrpTx;
uint8_t g_solWarmPriv[32] = {0};
int64_t g_solWarmUntilUs = 0;
void clearSolWarmKey() {
  SivarMC::zeroize(g_solWarmPriv, sizeof(g_solWarmPriv));
  g_solWarmUntilUs = 0;
}
double g_usdPriceHint = 0.0;
uint8_t g_solOwnerHint[32] = {0};
uint8_t g_solOwnerBump = 0;
bool g_solOwnerHintValid = false;

void formatBtcFromSats(uint64_t sats, char* out, size_t len) {
  uint64_t whole = sats / 100000000ULL;
  uint64_t frac = sats % 100000000ULL;
  char fracBuf[16];
  snprintf(fracBuf, sizeof(fracBuf), "%08llu", (unsigned long long)frac);
  int end = 7;
  while (end > 1 && fracBuf[end] == '0') fracBuf[end--] = '\0';
  if (frac == 0) snprintf(out, len, "%llu BTC", (unsigned long long)whole);
  else snprintf(out, len, "%llu.%s BTC", (unsigned long long)whole, fracBuf);
}

void formatUsdApprox(double usd, char* out, size_t len) {
  if (usd < 0.01 && usd > 0.0) snprintf(out, len, "~<$0.01");
  else if (usd >= 1000.0) snprintf(out, len, "~$%.0f", usd);
  else snprintf(out, len, "~$%.2f", usd);
}

// ==========================================
// OLED 128x64 UI v2 HELPERS (ESTILO LEDGER / COLDCARD)
// ==========================================
static void oledHeaderBar(const char* title) {
  display.fillRect(0, 0, 128, 11, SSD1306_WHITE);
  display.setTextSize(1);
  display.setTextColor(SSD1306_BLACK);
  int tw = (int)strlen(title) * 6;
  int tx = (128 - tw) / 2;
  if (tx < 2) tx = 2;
  display.setCursor(tx, 2);
  display.print(title);
  display.setTextColor(SSD1306_WHITE);
}

static void oledFooterBar(const char* leftTxt, const char* rightTxt = nullptr) {
  display.drawFastHLine(0, 53, 128, SSD1306_WHITE);
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);
  if (leftTxt && leftTxt[0]) {
    display.setCursor(2, 55);
    display.print(leftTxt);
  }
  if (rightTxt && rightTxt[0]) {
    int rw = (int)strlen(rightTxt) * 6;
    display.setCursor(126 - rw, 55);
    display.print(rightTxt);
  }
}

static void oledDrawShield(int16_t cx, int16_t cy) {
  display.drawRoundRect(cx - 9, cy - 10, 18, 13, 3, SSD1306_WHITE);
  display.drawLine(cx - 9, cy + 2, cx, cy + 10, SSD1306_WHITE);
  display.drawLine(cx + 9, cy + 2, cx, cy + 10, SSD1306_WHITE);
  display.drawLine(cx - 4, cy - 1, cx - 1, cy + 2, SSD1306_WHITE);
  display.drawLine(cx - 1, cy + 2, cx + 5, cy - 4, SSD1306_WHITE);
}

static void oledDrawBle(int16_t cx, int16_t cy) {
  display.drawCircle(cx, cy, 11, SSD1306_WHITE);
  display.drawLine(cx, cy - 7, cx, cy + 7, SSD1306_WHITE);
  display.drawLine(cx, cy - 7, cx + 4, cy - 3, SSD1306_WHITE);
  display.drawLine(cx + 4, cy - 3, cx - 4, cy + 4, SSD1306_WHITE);
  display.drawLine(cx - 4, cy - 4, cx + 4, cy + 3, SSD1306_WHITE);
  display.drawLine(cx + 4, cy + 3, cx, cy + 7, SSD1306_WHITE);
}

static void oledDrawKey(int16_t cx, int16_t cy) {
  display.drawCircle(cx - 4, cy, 4, SSD1306_WHITE);
  display.drawLine(cx, cy, cx + 8, cy, SSD1306_WHITE);
  display.drawLine(cx + 5, cy, cx + 5, cy + 4, SSD1306_WHITE);
  display.drawLine(cx + 8, cy, cx + 8, cy + 3, SSD1306_WHITE);
}

static void oledDrawTrash(int16_t cx, int16_t cy) {
  display.drawLine(cx - 6, cy - 5, cx + 6, cy - 5, SSD1306_WHITE);
  display.drawRect(cx - 2, cy - 7, 5, 2, SSD1306_WHITE);
  display.drawRect(cx - 5, cy - 4, 11, 10, SSD1306_WHITE);
  display.drawLine(cx - 2, cy - 2, cx - 2, cy + 4, SSD1306_WHITE);
  display.drawLine(cx + 2, cy - 2, cx + 2, cy + 4, SSD1306_WHITE);
}

static void oledDrawQr(int16_t cx, int16_t cy) {
  display.drawRect(cx - 7, cy - 7, 5, 5, SSD1306_WHITE);
  display.fillRect(cx - 5, cy - 5, 1, 1, SSD1306_WHITE);
  display.drawRect(cx + 2, cy - 7, 5, 5, SSD1306_WHITE);
  display.fillRect(cx + 4, cy - 5, 1, 1, SSD1306_WHITE);
  display.drawRect(cx - 7, cy + 2, 5, 5, SSD1306_WHITE);
  display.fillRect(cx - 5, cy + 4, 1, 1, SSD1306_WHITE);
  display.fillRect(cx + 2, cy + 2, 2, 2, SSD1306_WHITE);
  display.fillRect(cx + 5, cy + 5, 2, 2, SSD1306_WHITE);
}

static void oledDrawCarouselArrows() {
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);
  display.setCursor(2, 28); display.print("<");
  display.setCursor(120, 28); display.print(">");
}

void executeMultiChainSigning();

WalletState currentState = STATE_NO_WALLET;
int receiveCoinOption = 0; // 0: BTC, 1: EVM, 2: SOL, 3: ZPUB, 4: Volver

// Menú y variables para creación / importación
int noWalletMenuOption = 0; // 0: Crear Auto, 1: Crear con Dados, 2: Importar Seed
int g_importWordIdx = 0;    // 0..11
char g_importPrefix[12] = {0};
int g_importPrefixLen = 0;
char g_importCandidate[24] = {0};
char g_nextLetters[28] = {0};
int g_candidateCount = 0;
bool g_exactMatchFound = false;
int g_importCharIndex = 0;

// Modo Dados Físicos (50 lanzamientos D6 = 129.25 bits de entropía física)
#define DICE_ROLLS_REQUIRED 50
char g_diceRolls[DICE_ROLLS_REQUIRED + 1] = {0};
int g_diceRollCount = 0;
int g_diceOptionIndex = 0; // 0..5 para caras '1'..'6', 6 para '<' (deshacer)

// Acumulador de entropía continua por jitter biológico en pulsaciones
mbedtls_sha256_context g_jitter_ctx;
bool g_jitter_ctx_inited = false;

// Estado de inicialización bajo demanda de BLE
bool bleInitialized = false;

// Datos en RAM (Hardening: Buffers fijos en RAM con zeroización estricta, sin Arduino String para secretos)
char g_mnemonic[256] = {0};
char g_passphrase[64] = {0};
char g_mnemonicWords[12][24] = {{0}};
char g_inputBuffer[64] = {0};
int g_inputBufferLen = 0;
String currentZpub = "";
String currentAddress = "";
int currentAddressIndex = 0;
int currentAddressChange = 0; // 0: recepción externa, 1: cambio
uint8_t g_masterFingerprint[4] = {0};
bool g_hasMasterFingerprint = false;
uint64_t g_allowedZpubUntil = 0;
bool isSigningPassphrase = false;
bool g_hasPassphrase = false;
WalletState pendingUnlockReturnState = STATE_READY_HOME;

// PSBT y Firma de Transacciones
struct ExternalPaymentDest {
  String address;
  uint64_t amount;
};
#define MAX_PSBT_DESTS 8
ExternalPaymentDest psbtDestList[MAX_PSBT_DESTS];
uint8_t psbtReviewDestIdx = 0;
bool psbtAllDestsReviewed = false;

PSBT g_currentPsbt;
String psbtDestAddress = "";
uint64_t psbtAmountSats = 0;
uint64_t psbtFeeSats = 0;
uint8_t psbtDestCount = 0;
bool psbtHighFee = false;
bool isSigningPSBT = false;
String psbtSerialBuffer = "";

// Bluetooth Low Energy (con sincronización segura mediante Mutex FreeRTOS)
static SemaphoreHandle_t bleMutex = NULL;
BLEServer *pBleServer = nullptr;
BLECharacteristic *pBleTxChar = nullptr;
bool bleConnected = false;
bool bleActive = false;
volatile bool bleScreenNeedsUpdate = false;
String bleRxBuffer = "";
volatile bool pendingBleCommand = false;
String incomingBleCommand = "";

// Teclado arcade Passphrase (Hardening: soporte de mayúsculas, minúsculas, números y símbolos para alta entropía)
const char charset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_@.!#";
const int charsetLen = sizeof(charset) - 1;
int charIndex = 0;

// Mnemónico
int mnemonicPage = 0;

// PIN de seguridad (6 DÍGITOS = 1,000,000 combinaciones)
int pinDigits[6] = {0, 0, 0, 0, 0, 0};
int currentPinIndex = 0;
bool isSettingPin = false;
bool wantsToViewSeed = false;
bool wantsToDeleteWallet = false;
bool deleteSelectionIsYes = false;
const int MAX_PIN_ATTEMPTS = 5;

// Variables de botones con debounce
unsigned long pressStartTime = 0;
bool isPressed = false;
bool longPressTriggered = false;
const unsigned long LONG_PRESS_MS = 600;

unsigned long pressStartTime2 = 0;
bool isPressed2 = false;
bool longPressTriggered2 = false;
unsigned long ignoreBtn1Until = 0;
unsigned long ignoreBtn2Until = 0;
unsigned long bleEnteredAt = 0;

// Prototipos
#if !defined(CONFIG_IDF_TARGET_ESP32S3)
extern "C" bool bleInUse() { return true; }
extern "C" bool btClassicInUse() { return true; }
#endif

void renderScreen();
void handleShortPress();
void handleLongPress();
void handleButton2ShortPress();
void handleButton2LongPress();
void flushButton();
void updateImportCandidates();
extern "C" const char * const *mnemonic_wordlist(void);
void deriveWalletKeys();
void derivePublicAddress();
void saveWalletToNVS(const char* pinStr);
bool loadWalletFromNVS();
void clearWalletFromNVS();
bool verifyPinAndDecrypt(const char* pinStr);
void drawCenteredQRCode(const char* text, const char* label1, const char* label2);
void secureZero(void* v, size_t n);
void feedButtonJitter();
void initBleStack();
bool nistHealthCheck(const uint8_t* data, size_t len);
void setupMnemonicWordsFromGenerated(const char* m);
bool constantTimeCompare(const uint8_t* a, const uint8_t* b, size_t len);
void clearSecretsRAM();
void executePSBTSigning();
bool computeHMAC(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t dataLen, uint8_t* outMac);
bool deriveKeysFromPin(const char* pinStr, size_t pinLen, const uint8_t* salt, uint8_t* outAesKey, uint8_t* outHmacKey, uint32_t iterations);
bool generateSecureEntropy(uint8_t* outEntropy, size_t len, const char* optionalDiceStr = nullptr);
void handleIncomingCommand(String cmd, bool fromBle);
bool parseIncomingPSBT(const String& b64);
void startBle();
void stopBle();
void sendBleData(const String& str);

// ==========================================
// FUNCIONES DE SEGURIDAD CRIPTOGRÁFICA
// ==========================================
void secureZero(void* v, size_t n) {
  if (v == nullptr || n == 0) return;
  mbedtls_platform_zeroize(v, n);
}

void feedButtonJitter() {
  if (!g_jitter_ctx_inited) return;
  int64_t t = esp_timer_get_time();
  uint32_t c = esp_cpu_get_cycle_count();
  mbedtls_sha256_update(&g_jitter_ctx, (const unsigned char*)&t, sizeof(t));
  mbedtls_sha256_update(&g_jitter_ctx, (const unsigned char*)&c, sizeof(c));
}

bool constantTimeCompare(const uint8_t* a, const uint8_t* b, size_t len) {
  uint8_t diff = 0;
  for (size_t i = 0; i < len; i++) {
    diff |= (a[i] ^ b[i]);
  }
  return (diff == 0);
}

void clearSecretsRAM() {
  secureZero(g_mnemonic, sizeof(g_mnemonic));
  secureZero(g_passphrase, sizeof(g_passphrase));
  secureZero(g_inputBuffer, sizeof(g_inputBuffer));
  g_inputBufferLen = 0;
  for (int i = 0; i < 12; i++) {
    secureZero(g_mnemonicWords[i], sizeof(g_mnemonicWords[i]));
  }
  secureZero(g_diceRolls, sizeof(g_diceRolls));
  g_diceRollCount = 0;
  g_diceOptionIndex = 0;
  secureZero(g_importCandidate, sizeof(g_importCandidate));
  secureZero(g_importPrefix, sizeof(g_importPrefix));
  g_importPrefixLen = 0;
}

bool computeHMAC(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t dataLen, uint8_t* outMac) {
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!md_info) {
    mbedtls_md_free(&ctx);
    return false;
  }
  if (mbedtls_md_setup(&ctx, md_info, 1) != 0 ||
      mbedtls_md_hmac_starts(&ctx, key, keyLen) != 0 ||
      mbedtls_md_hmac_update(&ctx, data, dataLen) != 0 ||
      mbedtls_md_hmac_finish(&ctx, outMac) != 0) {
    mbedtls_md_free(&ctx);
    return false;
  }
  mbedtls_md_free(&ctx);
  return true;
}

// ==========================================
// PANTALLA DE PROGRESO PBKDF2 (UX: el desbloqueo/creacion con 600k iter toma ~30-40s;
// sin feedback el usuario cree que se congelo y resetea el dispositivo en medio del calculo)
// ==========================================
void drawKdfProgress(uint32_t done, uint32_t total) {
  static uint32_t lastDrawn = 0xFFFFFFFF;
  if (total == 0) { lastDrawn = 0xFFFFFFFF; return; }
  uint32_t pct = (uint32_t)(((uint64_t)done * 100) / total);
  if (pct == lastDrawn && pct != 0 && pct != 100) return; // redibujar solo si cambia el %
  lastDrawn = pct;
  display.clearDisplay();
  display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
  display.setTextColor(SSD1306_WHITE);
  display.setTextSize(1);
  // Layout sin solapamientos (fuente 8px de alto):
  // titulo y=7..15 | aviso y=19..27 | porcentaje y=31..39 | barra y=45..55
  display.setCursor(14, 7);
  display.println(tr("GENERANDO CLAVES", "DERIVING KEYS"));
  display.setCursor(22, 19);
  display.println(tr("NO APAGUES", "DO NOT UNPLUG"));
  display.setCursor(60 - (pct >= 10 ? 6 : 0), 31);
  display.print(pct); display.print("%");
  // Barra de progreso
  int barW = (int)((pct * 96) / 100);
  display.drawRect(14, 45, 100, 10, SSD1306_WHITE);
  display.fillRect(16, 47, barW, 6, SSD1306_WHITE);
  display.display();
}

// PBKDF2-HMAC-SHA256 troceado con callback de progreso.
// MATEMATICAMENTE IDENTICO al estandar RFC 2898 / mbedtls_pkcs5 (validado contra
// hashlib.pbkdf2_hmac con 5 vectores de prueba antes de integrar). El troceo solo
// agrega el callback y delay(1) de yield: el output es bit a bit el mismo.
static bool pbkdf2Sha256Progress(const unsigned char* pw, size_t pwLen,
                                  const uint8_t* salt, uint16_t saltLen,
                                  uint32_t iterations, uint8_t* out64,
                                  void (*progressCb)(uint32_t, uint32_t)) {
  if (pw == nullptr || salt == nullptr || out64 == nullptr || iterations < 1) return false;
  mbedtls_md_context_t h;
  mbedtls_md_init(&h);
  if (mbedtls_md_setup(&h, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1) != 0) {
    mbedtls_md_free(&h);
    return false;
  }
  const uint32_t CHUNK = 30000; // ~24 actualizaciones de pantalla en total (600k x 2 bloques)
  const uint32_t totalOps = iterations * 2;
  uint8_t U[32], T[32], saltBlock[20];
  bool ok = true;
  for (uint8_t block = 1; block <= 2 && ok; block++) {
    memcpy(saltBlock, salt, 16);
    saltBlock[16] = (uint8_t)(block >> 24);
    saltBlock[17] = (uint8_t)(block >> 16);
    saltBlock[18] = (uint8_t)(block >> 8);
    saltBlock[19] = (uint8_t)(block);
    if (mbedtls_md_hmac_starts(&h, pw, pwLen) != 0 ||
        mbedtls_md_hmac_update(&h, saltBlock, 20) != 0 ||
        mbedtls_md_hmac_finish(&h, U) != 0) { ok = false; break; }
    memcpy(T, U, 32);
    for (uint32_t c = 2; c <= iterations && ok; c++) {
      if (mbedtls_md_hmac_starts(&h, pw, pwLen) != 0 ||
          mbedtls_md_hmac_update(&h, U, 32) != 0 ||
          mbedtls_md_hmac_finish(&h, U) != 0) { ok = false; break; }
      for (int i = 0; i < 32; i++) T[i] ^= U[i];
      if ((c % CHUNK) == 0) {
        if (progressCb) progressCb(((uint32_t)(block - 1) * iterations) + c, totalOps);
        delay(1); // yield del watchdog mientras el usuario ve el progreso
      }
    }
    if (ok) memcpy(out64 + ((block - 1) * 32), T, 32);
  }
  secureZero(U, sizeof(U));
  secureZero(T, sizeof(T));
  secureZero(saltBlock, sizeof(saltBlock));
  mbedtls_md_free(&h);
  return ok;
}

bool deriveKeysFromPin(const char* pinStr, size_t pinLen, const uint8_t* salt, uint8_t* outAesKey, uint8_t* outHmacKey, uint32_t iterations, void (*progressCb)(uint32_t, uint32_t) = nullptr) {
  uint8_t derived[64] = {0};
  bool ok = pbkdf2Sha256Progress((const unsigned char*)pinStr, pinLen, salt, 16, iterations, derived, progressCb);
  if (!ok) {
    secureZero(derived, sizeof(derived));
    secureZero(outAesKey, 32);
    secureZero(outHmacKey, 32);
    return false;
  }
  memcpy(outAesKey, derived, 32);
  memcpy(outHmacKey, derived + 32, 32);
  secureZero(derived, sizeof(derived));
  return true;
}

// ============================================================
// COMPROBACIONES DE SANIDAD NIST SP 800-90B
// ============================================================
bool nistHealthCheck(const uint8_t* data, size_t len) {
  if (data == nullptr || len == 0) return false;

  // 1. Descartar bloques triviales (todo 0x00 o todo 0xFF)
  bool allZeros = true;
  bool allOnes = true;
  for (size_t i = 0; i < len; i++) {
    if (data[i] != 0x00) allZeros = false;
    if (data[i] != 0xFF) allOnes = false;
  }
  if (allZeros || allOnes) return false;

  // 2. Repetition Count Test: Rechazar si hay 4 o más bytes consecutivos idénticos
  int consecutive = 1;
  for (size_t i = 1; i < len; i++) {
    if (data[i] == data[i - 1]) {
      consecutive++;
      if (consecutive >= 4) {
        return false;
      }
    } else {
      consecutive = 1;
    }
  }

  return true;
}

// Helper para parsear la frase BIP-39 a palabras individuales
void setupMnemonicWordsFromGenerated(const char* m) {
  if (m) {
    strncpy(g_mnemonic, m, sizeof(g_mnemonic) - 1);
    g_mnemonic[sizeof(g_mnemonic) - 1] = '\0';
  }
  int wordIdx = 0;
  int startIdx = 0;
  size_t mLen = strlen(g_mnemonic);
  for (size_t i = 0; i <= mLen && wordIdx < 12; i++) {
    if (i == mLen || g_mnemonic[i] == ' ') {
      size_t wLen = i - startIdx;
      if (wLen >= sizeof(g_mnemonicWords[wordIdx])) wLen = sizeof(g_mnemonicWords[wordIdx]) - 1;
      strncpy(g_mnemonicWords[wordIdx], g_mnemonic + startIdx, wLen);
      g_mnemonicWords[wordIdx][wLen] = '\0';
      wordIdx++;
      startIdx = i + 1;
    }
  }

  // Sobrescribir el buffer estático interno de uBitcoin con ceros (anti-remanencia de secretos en RAM)
  uint8_t dummyEntropy[16] = {0};
  generateMnemonic(12, dummyEntropy, sizeof(dummyEntropy));
}

// ============================================================
// GENERACIÓN CRIPTOGRÁFICA DE ENTROPÍA (SECUENCIA ESTRICTA)
// 1. Pines flotantes + Jitter biológico continuo
// 2. SAR ADC TRNG (Warmup 128B + 32B captura + disable inmediato)
// 3. Mezcla SHA-256 + Dados físicos opcionales
// 4. Pruebas de sanidad NIST SP 800-90B
// ============================================================
bool generateSecureEntropy(uint8_t* outEntropy, size_t len, const char* optionalDiceStr) {
  uint8_t poolHash[32] = {0};
  bool success = false;

  for (int attempt = 0; attempt < 5; attempt++) {
    mbedtls_sha256_context sha_ctx;
    mbedtls_sha256_init(&sha_ctx);
    mbedtls_sha256_starts(&sha_ctx, 0);

    // ------------------------------------------------------------
    // PASO 1: Pines analógicos flotantes y jitter humano
    // SAR ADC en modo normal, ANTES de bootloader_random_enable()
    // ------------------------------------------------------------
    for (int round = 0; round < 64; round++) {
      uint32_t ccount = esp_cpu_get_cycle_count();
      int64_t t = esp_timer_get_time();

#if defined(CONFIG_IDF_TARGET_ESP32S3)
      // Canales analógicos ADC1 nativos en GPIO 1, 2, 3, 4 (ESP32-S3)
      int a1 = analogRead(1);
      int a2 = analogRead(2);
      int a3 = analogRead(3);
      int a4 = analogRead(4);
#else
      // Canales analógicos ADC1 nativos en GPIO 34, 35, 36, 39 (ESP32 clásico)
      int a1 = analogRead(34);
      int a2 = analogRead(35);
      int a3 = analogRead(36);
      int a4 = analogRead(39);
#endif

      mbedtls_sha256_update(&sha_ctx, (const unsigned char*)&ccount, sizeof(ccount));
      mbedtls_sha256_update(&sha_ctx, (const unsigned char*)&t, sizeof(t));
      mbedtls_sha256_update(&sha_ctx, (const unsigned char*)&a1, sizeof(a1));
      mbedtls_sha256_update(&sha_ctx, (const unsigned char*)&a2, sizeof(a2));
      mbedtls_sha256_update(&sha_ctx, (const unsigned char*)&a3, sizeof(a3));
      mbedtls_sha256_update(&sha_ctx, (const unsigned char*)&a4, sizeof(a4));
      delayMicroseconds(25);
    }

    // Incorporar el jitter acumulado de todos los clics y liberaciones desde boot
    if (g_jitter_ctx_inited) {
      mbedtls_sha256_context tmp_jitter;
      mbedtls_sha256_init(&tmp_jitter);
      mbedtls_sha256_clone(&tmp_jitter, &g_jitter_ctx);
      uint8_t jitterSummary[32] = {0};
      mbedtls_sha256_finish(&tmp_jitter, jitterSummary);
      mbedtls_sha256_free(&tmp_jitter);

      mbedtls_sha256_update(&sha_ctx, jitterSummary, sizeof(jitterSummary));
      secureZero(jitterSummary, sizeof(jitterSummary));
    }

    // ------------------------------------------------------------
    // PASO 2: Ruido térmico del SAR ADC con TRNG (Secuencia Segura)
    // analogRead() completamente terminado. Radios Wi-Fi/BT apagadas.
    // ------------------------------------------------------------
    bootloader_random_enable();

    // Warm-up: descartar 128 bytes para estabilizar capacitores del SAR ADC
    uint8_t warmup[128];
    esp_fill_random(warmup, sizeof(warmup));
    secureZero(warmup, sizeof(warmup));

    // Captura de 32 bytes de ruido térmico por hardware
    uint8_t hwRandom[32];
    esp_fill_random(hwRandom, sizeof(hwRandom));

    // Desactivar INMEDIATAMENTE para devolver el SAR ADC a su estado normal
    bootloader_random_disable();

    // ------------------------------------------------------------
    // PASO 3: Mezcla SHA-256 + Entropía Externa de Dados Físicos
    // ------------------------------------------------------------
    mbedtls_sha256_update(&sha_ctx, hwRandom, sizeof(hwRandom));
    secureZero(hwRandom, sizeof(hwRandom));

    if (optionalDiceStr != nullptr && strlen(optionalDiceStr) > 0) {
      mbedtls_sha256_update(&sha_ctx, (const unsigned char*)optionalDiceStr, strlen(optionalDiceStr));
    }

    mbedtls_sha256_finish(&sha_ctx, poolHash);
    mbedtls_sha256_free(&sha_ctx);

    // ------------------------------------------------------------
    // PASO 4: Pruebas de Sanidad NIST SP 800-90B
    // ------------------------------------------------------------
    if (nistHealthCheck(poolHash, sizeof(poolHash))) {
      success = true;
      break;
    } else {
      Serial.println("[ENTROPY WARN] NIST health check fallo, remuestreando...");
      secureZero(poolHash, sizeof(poolHash));
      delay(50);
    }
  }

  if (success) {
    memcpy(outEntropy, poolHash, len);
  }
  secureZero(poolHash, sizeof(poolHash));
  return success;
}

void flushButton() {
  feedButtonJitter();
  ignoreBtn1Until = millis() + 200;
  ignoreBtn2Until = millis() + 200;
  if (digitalRead(BUTTON_PIN) == LOW) {
    isPressed = true;
    longPressTriggered = true;
  } else {
    isPressed = false;
    longPressTriggered = false;
    pressStartTime = 0;
  }
  if (digitalRead(BUTTON_2_PIN) == LOW) {
    isPressed2 = true;
    longPressTriggered2 = true;
  } else {
    isPressed2 = false;
    longPressTriggered2 = false;
    pressStartTime2 = 0;
  }
}

// ==========================================
// FILTRADO DINÁMICO Y AUTOCOMPLETADO BIP-39 (4 letras)
// ==========================================
void updateImportCandidates() {
  const char * const *words = mnemonic_wordlist();
  g_candidateCount = 0;
  g_importCandidate[0] = '\0';
  g_exactMatchFound = false;

  bool letterSeen[26] = {false};
  int nextLetterCount = 0;

  for (int i = 0; i < 2048; i++) {
    const char* w = words[i];
    if (g_importPrefixLen == 0 || strncmp(w, g_importPrefix, g_importPrefixLen) == 0) {
      g_candidateCount++;
      if (g_candidateCount == 1) {
        strncpy(g_importCandidate, w, sizeof(g_importCandidate) - 1);
        g_importCandidate[sizeof(g_importCandidate) - 1] = '\0';
      }
      if (strcmp(w, g_importPrefix) == 0) {
        g_exactMatchFound = true;
        strncpy(g_importCandidate, w, sizeof(g_importCandidate) - 1);
        g_importCandidate[sizeof(g_importCandidate) - 1] = '\0';
      }
      if ((int)strlen(w) > g_importPrefixLen) {
        char nextCh = w[g_importPrefixLen];
        if (nextCh >= 'a' && nextCh <= 'z' && !letterSeen[nextCh - 'a']) {
          letterSeen[nextCh - 'a'] = true;
          g_nextLetters[nextLetterCount++] = nextCh;
        }
      }
    }
  }
  g_nextLetters[nextLetterCount] = '\0';
}

// ==========================================
// DECODIFICADOR UNIVERSAL DE DIRECCIONES (BIP-173 Bech32 y BIP-350 Bech32m Taproot)
// ==========================================
static uint32_t bech32_polymod_calc(const uint8_t* values, size_t len) {
  uint32_t chk = 1;
  static const uint32_t gen[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
  for (size_t i = 0; i < len; ++i) {
    uint8_t top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ values[i];
    for (size_t k = 0; k < 5; ++k) {
      if ((top >> k) & 1) chk ^= gen[k];
    }
  }
  return chk;
}

String formatTxOutAddress(const TxOut& out) {
  String uAddr = out.address(&Mainnet);
  if (uAddr.length() > 0) return uAddr;

  if (!out.scriptPubkey.scriptArray || out.scriptPubkey.scriptLen == 0) return "";
  const uint8_t* s = out.scriptPubkey.scriptArray;
  size_t len = out.scriptPubkey.scriptLen;

  // Native SegWit v0 (P2WPKH: 22b, P2WSH: 34b) o Taproot v1 (P2TR / BIP-341: 34b, 0x51 0x20)
  if ((len == 22 && s[0] == 0x00 && s[1] == 0x14) ||
      (len == 34 && s[0] == 0x00 && s[1] == 0x20) ||
      (len == 34 && s[0] == 0x51 && s[1] == 0x20)) {
    uint8_t witver = (s[0] == 0x51) ? 1 : 0;
    const uint8_t* witprog = s + 2;
    size_t witprog_len = s[1];

    static const char* b32_chars = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    uint8_t data[70];
    size_t datalen = 0;
    data[datalen++] = witver;

    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < witprog_len; i++) {
      acc = (acc << 8) | witprog[i];
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        data[datalen++] = (acc >> bits) & 0x1f;
      }
    }
    if (bits > 0) {
      data[datalen++] = (acc << (5 - bits)) & 0x1f;
    }

    uint8_t values[128];
    size_t val_len = 0;
    values[val_len++] = 'b' >> 5;
    values[val_len++] = 'c' >> 5;
    values[val_len++] = 0;
    values[val_len++] = 'b' & 31;
    values[val_len++] = 'c' & 31;
    for (size_t i = 0; i < datalen; i++) values[val_len++] = data[i];
    for (size_t i = 0; i < 6; i++) values[val_len++] = 0;

    uint32_t poly = bech32_polymod_calc(values, val_len);
    poly ^= (witver == 0) ? 1 : 0x2bc830a3; // BIP-173 (v0) usa 1, BIP-350 (v1 Taproot) usa 0x2bc830a3

    String res = (witver == 1) ? "bc1p" : "bc1q";
    for (size_t i = 1; i < datalen; i++) {
      res += b32_chars[data[i]];
    }
    for (size_t i = 0; i < 6; i++) {
      res += b32_chars[(poly >> (5 * (5 - i))) & 0x1f];
    }
    return res;
  }

  String hexStr = "";
  for (size_t k = 0; k < len && k < 6; k++) {
    if (s[k] < 0x10) hexStr += "0";
    hexStr += String(s[k], HEX);
  }
  return "Sc:" + hexStr;
}

// ==========================================
// PARSER Y VERIFICACIÓN CRIPTOGRÁFICA DE PSBT
// ==========================================
bool parseIncomingPSBT(const String& b64) {
  PSBT tempPsbt;
  size_t parsed = tempPsbt.parseBase64(b64);
  if (!tempPsbt.isValid() || tempPsbt.tx.outputsNumber == 0) {
    return false;
  }

  // Hardening Crítico: No sobrescribir variables globales prematuramente.
  // Todo el análisis y validación se realiza sobre variables temporales locales.
  uint64_t tempFeeSats = tempPsbt.fee();
  String tempDestAddress = "";
  uint64_t tempAmountSats = 0;
  uint8_t tempDestCount = 0;
  bool tempHighFee = false;
  ExternalPaymentDest tempDestList[MAX_PSBT_DESTS];
  uint8_t tempDestListCount = 0;

  HDPublicKey hdPub;
  bool hasPub = false;
  if (currentZpub.length() > 0) {
    hdPub = HDPublicKey(currentZpub.c_str());
    hasPub = true;
  }

  HDPublicKey changeBranch;
  if (hasPub) {
    changeBranch = hdPub.child(1); // 1 = rama interna de cambio BIP-84
  }

  for (size_t i = 0; i < tempPsbt.tx.outputsNumber; i++) {
    bool isChange = false;
    if (hasPub) {
      // 1. Verificación criptográfica instantánea vía metadatos BIP-174 (PSBT_OUT_BIP32_DERIVATION)
      if (tempPsbt.txOutsMeta != nullptr && tempPsbt.txOutsMeta[i].derivationsLen > 0 && tempPsbt.txOutsMeta[i].derivations != nullptr) {
        for (size_t j = 0; j < tempPsbt.txOutsMeta[i].derivationsLen; j++) {
          uint32_t* deriv = tempPsbt.txOutsMeta[i].derivations[j].derivation;
          size_t derivLen = tempPsbt.txOutsMeta[i].derivations[j].derivationLen;
          if (deriv == nullptr) continue;

          // Verificación de Master Fingerprint: previene falsos positivos en transacciones CoinJoin/PayJoin
          bool isOurFingerprint = false;
          if (g_hasMasterFingerprint) {
            if (memcmp(tempPsbt.txOutsMeta[i].derivations[j].fingerprint, g_masterFingerprint, 4) == 0) {
              isOurFingerprint = true;
            }
          } else {
            isOurFingerprint = true;
          }

          bool claimsChange = false;
          uint32_t childIdx = 0;

          // Ruta completa BIP-84: m/84'/0'/0'/1/<idx> (0x80000054 = 84', 0x80000000 = 0')
          if (derivLen == 5 && deriv[0] == 0x80000054 && deriv[1] == 0x80000000 && deriv[2] == 0x80000000 && deriv[3] == 1) {
            claimsChange = true;
            childIdx = deriv[4];
          } else if (derivLen == 2 && deriv[0] == 1) {
            // Ruta relativa desde la cuenta: 1/<idx>
            claimsChange = true;
            childIdx = deriv[1];
          }

          if (claimsChange) {
            // Hardening: El índice de cambio debe ser no-hardened (< 0x80000000)
            if (childIdx >= 0x80000000) {
              Serial.println("[ALERTA] Índice de cambio hardened inválido en metadato!");
              return false;
            }

            // REGLA CRÍTICA DE SEGURIDAD: Validación cruzada de scriptPubKey P2WPKH
            // Nunca confiamos en el metadato solo; derivamos criptográficamente el script P2WPKH real
            // de nuestra semilla y lo comparamos byte por byte con el destino del output.
            Script expectedScript = changeBranch.child(childIdx).script(P2WPKH);
            if (tempPsbt.tx.txOuts[i].scriptPubkey == expectedScript) {
              isChange = true;
              break;
            } else if (isOurFingerprint) {
              // Intento de spoofing: el metadato afirma tener nuestro fingerprint y ser nuestro vuelto,
              // pero el scriptPubkey real es de un atacante. Rechazo inmediato de seguridad!
              Serial.printf("[ALERTA DE SEGURIDAD] Output %d falsifica metadato de cambio!\n", (int)i);
              return false;
            }
          }
        }
      }

      // 2. Fallback (0..99) de escaneo dinámico solo si no traía metadatos de derivación
      if (!isChange) {
        for (uint32_t k = 0; k < 100; k++) {
          Script expectedScript = changeBranch.child(k).script(P2WPKH);
          if (tempPsbt.tx.txOuts[i].scriptPubkey == expectedScript) {
            isChange = true;
            break;
          }
        }
      }
    }

    if (!isChange) {
      tempDestCount++;
      if (tempDestCount > MAX_PSBT_DESTS) {
        Serial.printf("[ALERTA] Transaccion excede el maximo de salidas externas (%d)!\n", MAX_PSBT_DESTS);
        return false;
      }
      tempAmountSats += tempPsbt.tx.txOuts[i].amount;
      String addr = formatTxOutAddress(tempPsbt.tx.txOuts[i]);
      if (tempDestAddress.length() == 0) {
        tempDestAddress = addr;
      }
      if (tempDestListCount < MAX_PSBT_DESTS) {
        tempDestList[tempDestListCount].address = addr;
        tempDestList[tempDestListCount].amount = tempPsbt.tx.txOuts[i].amount;
        tempDestListCount++;
      }
    }
  }

  if (tempDestAddress.length() == 0 && tempPsbt.tx.outputsNumber > 0) {
    tempDestAddress = formatTxOutAddress(tempPsbt.tx.txOuts[0]);
    tempAmountSats = tempPsbt.tx.txOuts[0].amount;
    tempDestCount = 1;
    tempDestList[0].address = tempDestAddress;
    tempDestList[0].amount = tempAmountSats;
    tempDestListCount = 1;
  }

  // Alerta de comisión excesiva (mayor al monto a enviar o superior a 200,000 sats)
  if (tempFeeSats > tempAmountSats || tempFeeSats > 200000) {
    tempHighFee = true;
  }

  // ASIGNACIÓN ATÓMICA FINAL: Únicamente cuando todas las validaciones pasaron sin fallo
  g_currentPsbt = tempPsbt;
  psbtFeeSats = tempFeeSats;
  psbtDestAddress = tempDestAddress;
  psbtAmountSats = tempAmountSats;
  psbtDestCount = tempDestCount;
  psbtHighFee = tempHighFee;
  psbtReviewDestIdx = 0;
  psbtAllDestsReviewed = (psbtDestCount <= 1);
  for (uint8_t d = 0; d < tempDestListCount; d++) {
    psbtDestList[d] = tempDestList[d];
  }

  return true;
}

uint8_t signPSBTRobust(PSBT& psbt, const HDPrivateKey& root) {
  if (psbt.txInsMeta == nullptr) return 0;
  uint8_t counter = 0;

  {
    HDPrivateKey account = root.derive("m/84'/0'/0'");

    for (size_t i = 0; i < psbt.tx.inputsNumber; i++) {
      bool signedInput = false;

      // 1. Derivaciones explícitas del PSBT (BIP-174)
      if (psbt.txInsMeta[i].derivationsLen > 0 && psbt.txInsMeta[i].derivations != nullptr) {
        for (size_t j = 0; j < psbt.txInsMeta[i].derivationsLen; j++) {
          uint32_t* deriv = psbt.txInsMeta[i].derivations[j].derivation;
          size_t derivLen = psbt.txInsMeta[i].derivations[j].derivationLen;
          if (deriv == nullptr) continue;

          bool validPath = false;
          uint32_t change = 0;
          uint32_t idx = 0;

          // Restricción estricta de ruta: SOLO m/84'/0'/0'/[0|1]/<unhardened>
          if (derivLen == 5 && deriv[0] == 0x80000054 && deriv[1] == 0x80000000 && deriv[2] == 0x80000000) {
            if ((deriv[3] == 0 || deriv[3] == 1) && deriv[4] < 0x80000000) {
              validPath = true;
              change = deriv[3];
              idx = deriv[4];
            }
          } else if (derivLen == 2) {
            if ((deriv[0] == 0 || deriv[0] == 1) && deriv[1] < 0x80000000) {
              validPath = true;
              change = deriv[0];
              idx = deriv[1];
            }
          }

          if (validPath) {
            PrivateKey pk = account.child(change).child(idx);

            if (pk.publicKey() == psbt.txInsMeta[i].derivations[j].pubkey) {
              uint8_t h[32];
              uint64_t amount = psbt.txInsMeta[i].txOut.amount;
              // BIP-143: Para un input SegWit v0 (P2WPKH), el scriptCode para sigHashSegwit es P2PKH
              Script segwitScriptCode = pk.publicKey().script(P2PKH);
              psbt.tx.sigHashSegwit(h, i, segwitScriptCode, amount);
              Signature sig = pk.sign(h);

              uint8_t arr[67];
              arr[1] = 0x02; // PSBT_IN_PARTIAL_SIG
              uint8_t len = 1 + pk.publicKey().serialize(arr + 2, 65);
              arr[0] = len;
              Script k;
              k.parse(arr, len + 1);

              uint8_t varr[100];
              len = 1 + sig.serialize(varr + 1, 99);
              varr[0] = len;
              varr[len] = SIGHASH_ALL;
              Script val;
              val.parse(varr, len + 1);

              psbt.add(i + 1, &k, &val);
              counter++;
              signedInput = true;
            }

            // Wipe sensitive internals of PrivateKey before destructor
            pk.wipe();
          }

          if (signedInput) break;
        }
      }

      // 2. Búsqueda automática por dirección BIP-84 (0/x y 1/x) si no traía metadatos de derivación
      if (!signedInput) {
        uint64_t amount = psbt.txInsMeta[i].txOut.amount;
        for (uint32_t change = 0; change <= 1 && !signedInput; change++) {
          for (uint32_t idx = 0; idx < 100; idx++) {
            {
              PrivateKey pk = account.child(change).child(idx);

              Script expectedScript = pk.publicKey().script(P2WPKH);
              if (psbt.txInsMeta[i].txOut.scriptPubkey == expectedScript) {
                uint8_t h[32];
                // BIP-143: El scriptCode para sigHashSegwit es P2PKH
                Script segwitScriptCode = pk.publicKey().script(P2PKH);
                psbt.tx.sigHashSegwit(h, i, segwitScriptCode, amount);
                Signature sig = pk.sign(h);

                uint8_t arr[67];
                arr[1] = 0x02;
                uint8_t len = 1 + pk.publicKey().serialize(arr + 2, 65);
                arr[0] = len;
                Script k;
                k.parse(arr, len + 1);

                uint8_t varr[100];
                len = 1 + sig.serialize(varr + 1, 99);
                varr[0] = len;
                varr[len] = SIGHASH_ALL;
                Script val;
                val.parse(varr, len + 1);

                psbt.add(i + 1, &k, &val);
                counter++;
                signedInput = true;
              }

              // Wipe sensitive internals of PrivateKey before destructor
              pk.wipe();
            }

            if (signedInput) break;
          }
        }
      }
    }
    // Wipe sensitive internals of HDPrivateKey account before destructor
    account.wipe();
  }

  return counter;
}

void handleIncomingCommand(String cmd, bool fromBle) {
  cmd.trim();
  if (cmd.equalsIgnoreCase("PING")) {
    if (fromBle) sendBleData("PONG\n");
    else Serial.println("PONG");
    return;
  }

  if (cmd.equalsIgnoreCase("GET_VERSION")) {
    String vResp = String("VERSION:") + SIVAR_FW_VERSION + "\n";
    if (fromBle) sendBleData(vResp.c_str());
    else Serial.print(vResp);
    return;
  }
  // Hardening: Bloqueo estricto de activación remota de BLE. Requiere confirmación física en el botón.
  if (cmd.equalsIgnoreCase("BLE_ON") || cmd.equalsIgnoreCase("BLE_OFF")) {
    if (fromBle) sendBleData("ERROR:PHYSICAL_CONFIRMATION_REQUIRED\n");
    else Serial.println("ERROR:PHYSICAL_CONFIRMATION_REQUIRED");
    return;
  }
  // Hardening: Exportación de ZPUB protegida. Requiere autorización física explícita en pantalla (30s).
  if (cmd.equalsIgnoreCase("GET_ZPUB")) {
    if (esp_timer_get_time() > g_allowedZpubUntil) {
      if (fromBle) sendBleData("ERROR:NO_AUTH\n");
      else Serial.println("ERROR:NO_AUTH");
      return;
    }
    if (currentZpub.length() > 0) {
      String resp = "ZPUB:" + currentZpub + "\n";
      if (fromBle) sendBleData(resp);
      else Serial.print(resp);
    } else {
      if (fromBle) sendBleData("ERROR:NO_WALLET\n");
      else Serial.println("ERROR:NO_WALLET");
    }
    return;
  }

  // Exportación Multi-Chain (EVM + Solana): exige la MISMA ventana física de 30s
  if (cmd.equalsIgnoreCase("GET_EVM_ADDR") || cmd.equalsIgnoreCase("GET_SOL_ADDR") || cmd.equalsIgnoreCase("GET_XRP_ADDR") || cmd.equalsIgnoreCase("GET_ACCOUNTS")) {
    if (esp_timer_get_time() > g_allowedZpubUntil) {
      if (fromBle) sendBleData("ERROR:NO_AUTH\n");
      else Serial.println("ERROR:NO_AUTH");
      return;
    }
    if (currentZpub.length() == 0) {
      if (fromBle) sendBleData("ERROR:NO_WALLET\n");
      else Serial.println("ERROR:NO_WALLET");
      return;
    }
    if (currentEvmAddress.length() == 0 || currentSolAddress.length() == 0 || currentXrpAddress.length() == 0) {
      // Wallet creada antes de Multi-Chain: pedir PIN + Passphrase una sola vez para derivar y guardar EVM/SOL/XRP
      g_pendingSignType = SIGN_INIT_MC;
      isSigningPSBT = true;
      wantsToViewSeed = false;
      wantsToDeleteWallet = false;
      currentPinIndex = 0;
      for (int i = 0; i < 6; i++) pinDigits[i] = 0;
      currentState = STATE_INPUT_PIN_FOR_SEED;
      renderScreen();
      if (fromBle) sendBleData("ERROR:MULTICHAIN_NEEDS_UNLOCK\n");
      else Serial.println("ERROR:MULTICHAIN_NEEDS_UNLOCK");
      return;
    }
    String resp;
    if (cmd.equalsIgnoreCase("GET_EVM_ADDR")) {
      resp = "EVM_ADDR:" + currentEvmAddress + "\n";
    } else if (cmd.equalsIgnoreCase("GET_SOL_ADDR")) {
      resp = "SOL_ADDR:" + currentSolAddress + "\n";
    } else if (cmd.equalsIgnoreCase("GET_XRP_ADDR")) {
      resp = "XRP_ADDR:" + currentXrpAddress + "\n";
    } else {
      resp = "ACCOUNTS:" + currentZpub + "|" + currentEvmAddress + "|" + currentSolAddress + "|" + currentXrpAddress + "\n";
    }
    if (fromBle) sendBleData(resp);
    else Serial.print(resp);
    return;
  }

  // Firma EVM Type-2 (EIP-1559: ETH, ARB, POL, BASE, OP, BSC — nativo + USDC/USDT ERC-20)
  if (cmd.equalsIgnoreCase("GET_FINGERPRINT")) {
    char fp[9];
    SivarMC::computeWalletFingerprint(currentZpub.c_str(), fp);
    String resp = "FINGERPRINT:" + String(fp) + "\n";
    if (fromBle) sendBleData(resp);
    else Serial.print(resp);
    return;
  }

  if (cmd.equalsIgnoreCase("CANCEL_TX")) {
    bool canCancel = (currentState == STATE_PSBT_REVIEW || currentState == STATE_MC_TX_REVIEW || isSigningPSBT);
    if (canCancel) {
      clearSolWarmKey();
      SivarMC::zeroize(g_pendingRawTx, sizeof(g_pendingRawTx));
      g_pendingRawTxLen = 0;
      g_pendingSignType = SIGN_NONE;
      isSigningPSBT = false;
      psbtAllDestsReviewed = false;
      g_usdPriceHint = 0.0;
      g_solOwnerHintValid = false;
      currentState = STATE_READY_HOME;
      renderScreen();
    }
    if (fromBle) sendBleData("OK:TX_CANCELLED\n");
    else Serial.println("OK:TX_CANCELLED");
    return;
  }

  if (cmd.startsWith("SET_SOL_OWNER:")) {
    g_solOwnerHintValid = false;
    String rest = cmd.substring(14);
    rest.trim();
    int sep = rest.indexOf(':');
    if (sep == 64) {
      String hexOwner = rest.substring(0, 64);
      int bumpVal = rest.substring(sep + 1).toInt();
      if (bumpVal >= 0 && bumpVal <= 255 && SivarMC::hexToBytes(hexOwner.c_str(), g_solOwnerHint, 32) == 32) {
        g_solOwnerBump = (uint8_t)bumpVal;
        g_solOwnerHintValid = true;
      }
    }
    if (fromBle) sendBleData("OK:SOL_OWNER_SET\n");
    else Serial.println("OK:SOL_OWNER_SET");
    return;
  }

  if (cmd.startsWith("SET_USD:")) {
    String valStr = cmd.substring(8);
    valStr.trim();
    double v = valStr.toDouble();
    if (v > 0.0 && v < 1e9) g_usdPriceHint = v;
    else g_usdPriceHint = 0.0;
    if (fromBle) sendBleData("OK:USD_SET\n");
    else Serial.println("OK:USD_SET");
    return;
  }

  if (cmd.startsWith("SIGN_EVM:")) {
    bool isSafeIdleState = (currentZpub.length() > 0) && (
      currentState == STATE_READY_HOME ||
      currentState == STATE_MENU_RECEIVE ||
      currentState == STATE_SELECT_COIN ||
      currentState == STATE_BLE_WAITING ||
      currentState == STATE_SHOW_ADDRESS ||
      currentState == STATE_SHOW_ADDRESS_QR ||
      currentState == STATE_SHOW_ZPUB_QR ||
      currentState == STATE_SHOW_EVM_QR ||
      currentState == STATE_SHOW_SOL_QR ||
      currentState == STATE_PROMPT_BLE ||
      currentState == STATE_PROMPT_VIEW_SEED ||
      currentState == STATE_PROMPT_DELETE
    );
    if (!isSafeIdleState) {
      const char* err = (currentZpub.length() == 0) ? "ERROR:NO_WALLET\n" : "ERROR:BUSY_SIGNING\n";
      if (fromBle) sendBleData(err); else Serial.print(err);
      return;
    }
    String hexStr = cmd.substring(9);
    hexStr.trim();
    size_t rawLen = SivarMC::hexToBytes(hexStr.c_str(), g_pendingRawTx, sizeof(g_pendingRawTx));
    if (rawLen > 0 && SivarMC::parseEvmEip1559Unsigned(g_pendingRawTx, rawLen, g_parsedEvmTx, SivarMC::keccak256)) {
      g_pendingRawTxLen = rawLen;
      g_pendingSignType = SIGN_EVM_TX;
      if (fromBle) sendBleData("{\"status\":\"ok\",\"msg\":\"EVM_TX_LOADED\"}\n");
      else Serial.println("{\"status\":\"ok\",\"msg\":\"EVM_TX_LOADED\"}");
      currentState = STATE_MC_TX_REVIEW;
      renderScreen();
    } else {
      SivarMC::zeroize(g_pendingRawTx, sizeof(g_pendingRawTx));
      g_pendingRawTxLen = 0;
      g_pendingSignType = SIGN_NONE;
      if (fromBle) sendBleData("ERROR:INVALID_EVM_TX\n");
      else Serial.println("ERROR:INVALID_EVM_TX");
    }
    return;
  }

  // Pre-desbloqueo Solana (30s, un solo uso) para evitar expiracion de blockhash
  if (cmd.equalsIgnoreCase("SOL_UNLOCK")) {
    bool isSafeIdleState = (currentZpub.length() > 0) && (
      currentState == STATE_READY_HOME ||
      currentState == STATE_MENU_RECEIVE ||
      currentState == STATE_SELECT_COIN ||
      currentState == STATE_BLE_WAITING ||
      currentState == STATE_SHOW_ADDRESS ||
      currentState == STATE_SHOW_ADDRESS_QR ||
      currentState == STATE_SHOW_ZPUB_QR ||
      currentState == STATE_SHOW_EVM_QR ||
      currentState == STATE_SHOW_SOL_QR ||
      currentState == STATE_PROMPT_BLE ||
      currentState == STATE_PROMPT_VIEW_SEED ||
      currentState == STATE_PROMPT_DELETE
    );
    if (!isSafeIdleState) {
      const char* err = (currentZpub.length() == 0) ? "ERROR:NO_WALLET\n" : "ERROR:BUSY_SIGNING\n";
      if (fromBle) sendBleData(err); else Serial.print(err);
      return;
    }
    clearSolWarmKey();
    g_pendingSignType = SIGN_SOL_UNLOCK;
    isSigningPSBT = true;
    wantsToViewSeed = false;
    wantsToDeleteWallet = false;
    currentPinIndex = 0;
    for (int i = 0; i < 6; i++) pinDigits[i] = 0;
    currentState = STATE_INPUT_PIN_FOR_SEED;
    if (fromBle) sendBleData("SOL_UNLOCK_PIN\n");
    else Serial.println("SOL_UNLOCK_PIN");
    renderScreen();
    return;
  }

  // Firma Solana Legacy Message (SOL nativo + USDC/USDT SPL)
  if (cmd.startsWith("SIGN_SOL:")) {
    bool isSafeIdleState = (currentZpub.length() > 0) && (
      currentState == STATE_READY_HOME ||
      currentState == STATE_MENU_RECEIVE ||
      currentState == STATE_SELECT_COIN ||
      currentState == STATE_BLE_WAITING ||
      currentState == STATE_SHOW_ADDRESS ||
      currentState == STATE_SHOW_ADDRESS_QR ||
      currentState == STATE_SHOW_ZPUB_QR ||
      currentState == STATE_SHOW_EVM_QR ||
      currentState == STATE_SHOW_SOL_QR ||
      currentState == STATE_PROMPT_BLE ||
      currentState == STATE_PROMPT_VIEW_SEED ||
      currentState == STATE_PROMPT_DELETE
    );
    if (!isSafeIdleState) {
      const char* err = (currentZpub.length() == 0) ? "ERROR:NO_WALLET\n" : "ERROR:BUSY_SIGNING\n";
      if (fromBle) sendBleData(err); else Serial.print(err);
      return;
    }
    String hexStr = cmd.substring(9);
    hexStr.trim();
    size_t rawLen = SivarMC::hexToBytes(hexStr.c_str(), g_pendingRawTx, sizeof(g_pendingRawTx));
    if (rawLen > 0 && SivarMC::parseSolanaMessage(g_pendingRawTx, rawLen, g_parsedSolTx)) {
      if (g_parsedSolTx.isSplToken && g_solOwnerHintValid &&
          SivarMC::verifySolanaAtaOwner(g_solOwnerHint, g_parsedSolTx.mintRaw, g_solOwnerBump, g_parsedSolTx.destAtaRaw)) {
        SivarMC::encodeBase58(g_solOwnerHint, 32, g_parsedSolTx.destAddr, sizeof(g_parsedSolTx.destAddr));
      }
      g_solOwnerHintValid = false;
      g_pendingRawTxLen = rawLen;
      g_pendingSignType = SIGN_SOL_TX;
      if (fromBle) sendBleData("{\"status\":\"ok\",\"msg\":\"SOL_TX_LOADED\"}\n");
      else Serial.println("{\"status\":\"ok\",\"msg\":\"SOL_TX_LOADED\"}");
      currentState = STATE_MC_TX_REVIEW;
      renderScreen();
    } else {
      SivarMC::zeroize(g_pendingRawTx, sizeof(g_pendingRawTx));
      g_pendingRawTxLen = 0;
      g_pendingSignType = SIGN_NONE;
      if (fromBle) sendBleData("ERROR:INVALID_SOL_TX\n");
      else Serial.println("ERROR:INVALID_SOL_TX");
    }
    return;
  }

  // Firma XRP Ledger (XRP nativo + RLUSD + TrustSet oficial RLUSD)
  if (cmd.startsWith("SIGN_XRP:")) {
    bool isSafeIdleState = (currentZpub.length() > 0) && (
      currentState == STATE_READY_HOME ||
      currentState == STATE_MENU_RECEIVE ||
      currentState == STATE_SELECT_COIN ||
      currentState == STATE_BLE_WAITING ||
      currentState == STATE_SHOW_ADDRESS ||
      currentState == STATE_SHOW_ADDRESS_QR ||
      currentState == STATE_SHOW_ZPUB_QR ||
      currentState == STATE_SHOW_EVM_QR ||
      currentState == STATE_SHOW_SOL_QR ||
      currentState == STATE_SHOW_XRP_ADDR ||
      currentState == STATE_SHOW_XRP_QR ||
      currentState == STATE_PROMPT_BLE ||
      currentState == STATE_PROMPT_VIEW_SEED ||
      currentState == STATE_PROMPT_DELETE
    );
    if (!isSafeIdleState) {
      const char* err = (currentZpub.length() == 0) ? "ERROR:NO_WALLET\n" : "ERROR:BUSY_SIGNING\n";
      if (fromBle) sendBleData(err); else Serial.print(err);
      return;
    }
    String hexStr = cmd.substring(9);
    hexStr.trim();
    size_t rawLen = SivarMC::hexToBytes(hexStr.c_str(), g_pendingRawTx, sizeof(g_pendingRawTx));
    if (rawLen > 0 && SivarMC::parseXrpTx(g_pendingRawTx, rawLen, g_parsedXrpTx)) {
      g_pendingRawTxLen = rawLen;
      g_pendingSignType = SIGN_XRP_TX;
      if (fromBle) sendBleData("{\"status\":\"ok\",\"msg\":\"XRP_TX_LOADED\"}\n");
      else Serial.println("{\"status\":\"ok\",\"msg\":\"XRP_TX_LOADED\"}");
      currentState = STATE_MC_TX_REVIEW;
      renderScreen();
    } else {
      SivarMC::zeroize(g_pendingRawTx, sizeof(g_pendingRawTx));
      g_pendingRawTxLen = 0;
      g_pendingSignType = SIGN_NONE;
      if (fromBle) sendBleData("ERROR:INVALID_XRP_TX\n");
      else Serial.println("ERROR:INVALID_XRP_TX");
    }
    return;
  }

  // HARDENING DE PRIVACIDAD: derivar direcciones revela tu historial de recepción.
  // Se exige la MISMA ventana de confirmación física de 30s que GET_ZPUB (g_allowedZpubUntil).
  // (GET_ADDR y VERIFY_ADDR comparten la puerta: sin botón físico, ERROR:NO_AUTH)
  if (cmd.equalsIgnoreCase("GET_ADDR") || cmd.equalsIgnoreCase("CMD:GET_ADDR")) {
    if (esp_timer_get_time() > g_allowedZpubUntil) {
      if (fromBle) sendBleData("ERROR:NO_AUTH\n");
      else Serial.println("ERROR:NO_AUTH");
      return;
    }
  }

  // Verificación remota de dirección HD solicitada desde Signer/Web
  if (cmd.startsWith("VERIFY_ADDR:") || cmd.startsWith("CMD:VERIFY_ADDR:")) {
    if (esp_timer_get_time() > g_allowedZpubUntil) {
      if (fromBle) sendBleData("ERROR:NO_AUTH\n");
      else Serial.println("ERROR:NO_AUTH");
      return;
    }
    bool isSafeIdleState = (currentZpub.length() > 0) && (
      currentState == STATE_READY_HOME ||
      currentState == STATE_MENU_RECEIVE ||
      currentState == STATE_SELECT_COIN ||
      currentState == STATE_BLE_WAITING ||
      currentState == STATE_SHOW_ADDRESS ||
      currentState == STATE_SHOW_ADDRESS_QR ||
      currentState == STATE_SHOW_ZPUB_QR ||
      currentState == STATE_PROMPT_BLE ||
      currentState == STATE_PROMPT_VIEW_SEED ||
      currentState == STATE_PROMPT_DELETE
    );

    if (!isSafeIdleState) {
      if (currentZpub.length() == 0) {
        if (fromBle) sendBleData("ERROR:NO_WALLET\n");
        else Serial.println("ERROR:NO_WALLET");
      } else {
        if (fromBle) sendBleData("ERROR:BUSY_SIGNING\n");
        else Serial.println("ERROR:BUSY_SIGNING");
      }
      return;
    }
    String payload = cmd;
    int firstColon = payload.indexOf(':');
    payload = payload.substring(firstColon + 1);
    if (payload.startsWith("VERIFY_ADDR:")) {
      payload = payload.substring(12);
    }
    payload.trim();

    int change = 0;
    int idx = 0;
    int subColon = payload.indexOf(':');
    if (subColon != -1) {
      change = payload.substring(0, subColon).toInt();
      idx = payload.substring(subColon + 1).toInt();
    } else {
      idx = payload.toInt();
    }

    if (idx < 0 || idx > 10000 || (change != 0 && change != 1)) {
      if (fromBle) sendBleData("ERROR:INVALID_INDEX\n");
      else Serial.println("ERROR:INVALID_INDEX");
      return;
    }

    HDPublicKey hdPub(currentZpub.c_str());
    HDPublicKey targetPub = hdPub.child(change).child(idx);
    char addrBuf[90];
    targetPub.segwitAddress(addrBuf, sizeof(addrBuf));
    String derivedAddr = String(addrBuf);

    currentAddressIndex = idx;
    currentAddressChange = change;
    currentAddress = derivedAddr;
    currentState = STATE_SHOW_ADDRESS;
    renderScreen();

    String resp = "ADDR:" + String(change) + ":" + String(idx) + ":" + derivedAddr + "\n";
    if (fromBle) sendBleData(resp);
    else Serial.print(resp);
    return;
  }

  if (cmd.equalsIgnoreCase("GET_ADDR") || cmd.equalsIgnoreCase("CMD:GET_ADDR")) {
    if (currentZpub.length() == 0) {
      if (fromBle) sendBleData("ERROR:NO_WALLET\n");
      else Serial.println("ERROR:NO_WALLET");
      return;
    }
    if (currentAddress.length() == 0) {
      derivePublicAddress();
    }
    String resp = "ADDR:" + String(currentAddressChange) + ":" + String(currentAddressIndex) + ":" + currentAddress + "\n";
    if (fromBle) sendBleData(resp);
    else Serial.print(resp);
    return;
  }

  String b64 = "";
  if (cmd.startsWith("PSBT:")) {
    b64 = cmd.substring(5);
  } else if (cmd.startsWith("cHNidP8")) {
    b64 = cmd;
  }

  if (b64.length() > 0) {
    bool isSafeIdleState = (currentZpub.length() > 0) && (
      currentState == STATE_READY_HOME ||
      currentState == STATE_MENU_RECEIVE ||
      currentState == STATE_SELECT_COIN ||
      currentState == STATE_BLE_WAITING ||
      currentState == STATE_SHOW_ADDRESS ||
      currentState == STATE_SHOW_ADDRESS_QR ||
      currentState == STATE_SHOW_ZPUB_QR ||
      currentState == STATE_PROMPT_BLE ||
      currentState == STATE_PROMPT_VIEW_SEED ||
      currentState == STATE_PROMPT_DELETE
    );

    if (!isSafeIdleState) {
      if (currentZpub.length() == 0) {
        if (fromBle) sendBleData("ERROR:NO_WALLET\n");
        else Serial.println("ERROR:NO_WALLET");
      } else {
        if (fromBle) sendBleData("ERROR:BUSY_SIGNING\n");
        else Serial.println("ERROR:BUSY_SIGNING");
      }
      return;
    }
    b64.trim();
    if (parseIncomingPSBT(b64)) {
      if (fromBle) sendBleData("{\"status\":\"ok\",\"msg\":\"PSBT_LOADED\"}\n");
      else Serial.println("{\"status\":\"ok\",\"msg\":\"PSBT_LOADED\"}");
      currentState = STATE_PSBT_REVIEW;
      renderScreen();
    } else {
      if (fromBle) sendBleData("ERROR:INVALID_PSBT\n");
      else Serial.println("ERROR:INVALID_PSBT");
    }
    return;
  }
}

// ==========================================
// CONTROLADOR BLUETOOTH LOW ENERGY (BLE)
// ==========================================
class BleServerCallbacks: public BLEServerCallbacks {
  void onConnect(BLEServer* pServer) {
    bleConnected = true;
    BLEDevice::getAdvertising()->stop(); // Enlace exclusivo: se oculta a otros
    bleScreenNeedsUpdate = true;
  }
  void onDisconnect(BLEServer* pServer) {
    bleConnected = false;
    if (bleActive) {
      BLEDevice::startAdvertising();
      bleScreenNeedsUpdate = true;
    }
  }
};

class BleRxCallbacks: public BLECharacteristicCallbacks {
  void onWrite(BLECharacteristic *pCharacteristic) {
    String rxValue = pCharacteristic->getValue().c_str();
    if (rxValue.length() > 0) {
      for (size_t i = 0; i < rxValue.length(); i++) {
        char c = rxValue[i];
        if (c == '\n' || c == '\r') {
          bleRxBuffer.trim();
          if (bleRxBuffer.length() > 0) {
            if (bleMutex != NULL && xSemaphoreTake(bleMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
              if (!pendingBleCommand) {
                incomingBleCommand = bleRxBuffer;
                pendingBleCommand = true;
              }
              xSemaphoreGive(bleMutex);
            }
            bleRxBuffer = "";
          }
        } else {
          if (bleRxBuffer.length() < 8192) {
            bleRxBuffer += c;
          }
        }
      }
    }
  }
};

void initBleStack() {
  if (bleInitialized) return;
  Serial.println("[BLE] Inicializando stack BLE..."); Serial.flush();

  BLEDevice::init("SIVAR-COLD-WALLET");
  esp_ble_tx_power_set(ESP_BLE_PWR_TYPE_DEFAULT, ESP_PWR_LVL_N3);
  esp_ble_tx_power_set(ESP_BLE_PWR_TYPE_ADV, ESP_PWR_LVL_N3);

  pBleServer = BLEDevice::createServer();
  pBleServer->setCallbacks(new BleServerCallbacks());

  BLEService *pService = pBleServer->createService(BLE_SERVICE_UUID);
  pBleTxChar = pService->createCharacteristic(
                 BLE_CHARACTERISTIC_UUID_TX,
                 BLECharacteristic::PROPERTY_NOTIFY
               );
  pBleTxChar->addDescriptor(new BLE2902());

  BLECharacteristic *pRxChar = pService->createCharacteristic(
                                 BLE_CHARACTERISTIC_UUID_RX,
                                 BLECharacteristic::PROPERTY_WRITE | BLECharacteristic::PROPERTY_WRITE_NR
                               );
  pRxChar->setCallbacks(new BleRxCallbacks());
  pService->start();

  BLEAdvertising *pAdvertising = BLEDevice::getAdvertising();
  pAdvertising->addServiceUUID(BLE_SERVICE_UUID);
  pAdvertising->setScanResponse(true);
  pAdvertising->setMinPreferred(0x06);
  pAdvertising->setMaxPreferred(0x12);

  bleInitialized = true;
  Serial.printf("[BLE] BLE inicializado OK. Heap libre: %u bytes\n", ESP.getFreeHeap()); Serial.flush();
}

void startBle() {
  if (!bleInitialized) {
    initBleStack();
  }
  if (bleActive) return;

  BLEDevice::startAdvertising();
  bleActive = true;
  bleConnected = false;
  bleRxBuffer = "";
  Serial.printf("[BLE] BLE Activo y Anunciando. Heap libre: %u bytes\n", ESP.getFreeHeap());
}

void stopBle() {
  if (!bleInitialized || !bleActive) return;
  bleActive = false;
  BLEDevice::getAdvertising()->stop();
  if (bleConnected && pBleServer != nullptr) {
    pBleServer->disconnect(pBleServer->getConnId());
  }
  bleConnected = false;
  Serial.println("[BLE] BLE Publicidad pausada y cliente desconectado");
}

void sendBleData(const String& str) {
  if (!bleInitialized || !pBleTxChar || !bleConnected) return;
  size_t len = str.length();
  size_t offset = 0;
  while (offset < len) {
    size_t chunkLen = len - offset;
    if (chunkLen > 120) chunkLen = 120;
    String chunk = str.substring(offset, offset + chunkLen);
    pBleTxChar->setValue((uint8_t*)chunk.c_str(), chunk.length());
    pBleTxChar->notify();
    delay(20);
    offset += chunkLen;
  }
}

// ==========================================
// SETUP
// ==========================================
void setup() {
  REG_CLR_BIT(RTC_CNTL_BROWN_OUT_REG, RTC_CNTL_BROWN_OUT_ENA);
  bleMutex = xSemaphoreCreateMutex();
  Serial.begin(115200);
  pinMode(BUTTON_PIN, INPUT_PULLUP);
  pinMode(BUTTON_2_PIN, INPUT_PULLUP);

  // Inicializar acumulador de jitter continuo desde el primer microsegundo de arranque
  mbedtls_sha256_init(&g_jitter_ctx);
  mbedtls_sha256_starts(&g_jitter_ctx, 0);
  g_jitter_ctx_inited = true;
  feedButtonJitter();

  delay(150);

  // BLE diferido: Las radios Wi-Fi y BLE permanecen 100% apagadas durante la creación
  // de semilla para no interferir con el SAR ADC ni corromper el TRNG
  Serial.println("[SETUP] Hardware inicializado. Stack BLE diferido on-demand."); Serial.flush();

  Wire.begin(OLED_SDA_PIN, OLED_SCL_PIN);
  Wire.setTimeOut(100);
  Wire.setClock(100000); // 100 kHz estándar para máxima estabilidad I2C con OLED y radio activa

  bool oledReady = false;
  for (int attempt = 0; attempt < 5; attempt++) {
    if (display.begin(SSD1306_SWITCHCAPVCC, 0x3C)) {
      oledReady = true;
      break;
    }
    delay(100);
  }

  if (!oledReady) {
    delay(500);
    esp_restart();
  }

  display.clearDisplay();
  display.setTextColor(SSD1306_WHITE);
  display.setTextSize(1);
  display.setCursor(14, 25);
  display.println("SIVAR COLD WALLET");
  display.display();
  delay(500);

  prefs.begin("bip39_sec", false);
  int failedAttempts = prefs.getInt("failed_attempts", 0);
  prefs.end();

  if (failedAttempts >= MAX_PIN_ATTEMPTS) {
    display.clearDisplay();
    display.setCursor(10, 20);
    display.println("BLOQUEO SEGURIDAD");
    display.setCursor(10, 35);
    display.println("Borrando flash...");
    display.display();
    delay(2000);
    clearWalletFromNVS();
    currentState = STATE_NO_WALLET;
    renderScreen();
    return;
  }

  loadLangPref();
  if (loadWalletFromNVS()) {
    initBleStack();
    if (currentZpub.length() == 0) {
      wantsToViewSeed = false;
      wantsToDeleteWallet = false;
      isSigningPSBT = false;
      currentPinIndex = 0;
      for (int i = 0; i < 6; i++) pinDigits[i] = 0;
      currentState = STATE_INPUT_PIN_FOR_SEED;
    } else {
      currentState = STATE_READY_HOME;
    }
  } else {
    currentState = STATE_NO_WALLET;
  }
  renderScreen();
  flushButton();
}

// ==========================================
// LOOP BOTÓN Y PUERTOS
// ==========================================
void loop() {
  if (g_solWarmUntilUs != 0 && esp_timer_get_time() >= g_solWarmUntilUs) {
    clearSolWarmKey();
  }
  if (bleScreenNeedsUpdate) {
    bleScreenNeedsUpdate = false;
    if (currentState == STATE_BLE_WAITING) {
      renderScreen();
    }
  }

  // Refresco honesto del estado AUTH en pantalla BLE: al expirar la ventana de 30 s
  // (sin eventos BLE que redibujen), retirar el "ACTIVA" para no enganar al usuario.
  {
    static bool lastAuthActive = false;
    bool authActive = (currentState == STATE_BLE_WAITING) && (esp_timer_get_time() < g_allowedZpubUntil);
    if (authActive != lastAuthActive) {
      lastAuthActive = authActive;
      if (currentState == STATE_BLE_WAITING) renderScreen();
    }
  }

  String bleCmd = "";
  if (bleMutex != NULL && xSemaphoreTake(bleMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
    if (pendingBleCommand) {
      bleCmd = incomingBleCommand;
      incomingBleCommand = "";
      pendingBleCommand = false;
    }
    xSemaphoreGive(bleMutex);
  }

  if (bleCmd.length() > 0) {
    handleIncomingCommand(bleCmd, true);
  }

  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\n' || c == '\r') {
      psbtSerialBuffer.trim();
      if (psbtSerialBuffer.length() > 0) {
        handleIncomingCommand(psbtSerialBuffer, false);
        psbtSerialBuffer = "";
      }
    } else {
      if (psbtSerialBuffer.length() < 8192) {
        psbtSerialBuffer += c;
      }
    }
  }

  int btnState = digitalRead(BUTTON_PIN);

  if (btnState == LOW && !isPressed) {
    if (millis() >= ignoreBtn1Until) {
      isPressed = true;
      pressStartTime = millis();
      longPressTriggered = false;
      feedButtonJitter();
    }
  } else if (btnState == LOW && isPressed) {
    if (!longPressTriggered && (millis() - pressStartTime >= LONG_PRESS_MS)) {
      longPressTriggered = true;
      handleLongPress();
      renderScreen();
    }
  } else if (btnState == HIGH && isPressed) {
    isPressed = false;
    feedButtonJitter();
    if (longPressTriggered) {
      longPressTriggered = false;
      ignoreBtn1Until = millis() + 200;
    } else {
      unsigned long duration = millis() - pressStartTime;
      if (millis() >= ignoreBtn1Until && duration > 30 && duration < LONG_PRESS_MS) {
        handleShortPress();
        renderScreen();
      }
    }
  }

  // ==========================================
  // BOTÓN 2 (EXTERNO en GPIO 10/4): RETROCEDER
  // ==========================================
  int btnState2 = digitalRead(BUTTON_2_PIN);

  if (btnState2 == LOW && !isPressed2) {
    if (millis() >= ignoreBtn2Until) {
      isPressed2 = true;
      pressStartTime2 = millis();
      longPressTriggered2 = false;
      feedButtonJitter();
    }
  } else if (btnState2 == LOW && isPressed2) {
    if (!longPressTriggered2 && (millis() - pressStartTime2 >= LONG_PRESS_MS)) {
      longPressTriggered2 = true;
      handleButton2LongPress();
      renderScreen();
    }
  } else if (btnState2 == HIGH && isPressed2) {
    isPressed2 = false;
    feedButtonJitter();
    if (longPressTriggered2) {
      longPressTriggered2 = false;
      ignoreBtn2Until = millis() + 200;
    } else {
      unsigned long duration2 = millis() - pressStartTime2;
      if (millis() >= ignoreBtn2Until && duration2 > 30 && duration2 < LONG_PRESS_MS) {
        handleButton2ShortPress();
        renderScreen();
      }
    }
  }

  delay(10);
}

// ==========================================
// ACCIONES DE BOTÓN: CORTO (SIGUIENTE / NAVEGAR)
// ==========================================
void handleShortPress() {
  switch (currentState) {
    case STATE_NO_WALLET:
      noWalletMenuOption = (noWalletMenuOption + 1) % 3;
      break;

    case STATE_DICE_ENTROPY:
      g_diceOptionIndex = (g_diceOptionIndex + 1) % 7;
      break;

    case STATE_IMPORT_MNEMONIC: {
      int numL = strlen(g_nextLetters);
      bool hasOkAction = (g_candidateCount == 1 || g_exactMatchFound);
      int totalItems = numL + 1 + (hasOkAction ? 1 : 0);
      if (totalItems > 0) {
        g_importCharIndex = (g_importCharIndex + 1) % totalItems;
      }
      break;
    }

    case STATE_SHOW_INITIAL_MNEMONIC:
      mnemonicPage = (mnemonicPage + 1) % 4;
      break;

    case STATE_NOTICE_PASSPHRASE:
      break;

    case STATE_INPUT_PASSPHRASE:
      charIndex = (charIndex + 1) % (charsetLen + 3);
      break;

    case STATE_SET_PIN:
    case STATE_INPUT_PIN_FOR_SEED:
      pinDigits[currentPinIndex] = (pinDigits[currentPinIndex] + 1) % 10;
      break;

    case STATE_READY_HOME:
      currentState = STATE_MENU_RECEIVE;
      break;

    case STATE_MENU_RECEIVE:
      currentState = STATE_PROMPT_BLE;
      break;

    case STATE_SELECT_COIN:
      receiveCoinOption = (receiveCoinOption + 1) % 6;
      break;

    case STATE_SHOW_ADDRESS:
      currentState = STATE_SHOW_ADDRESS_QR;
      break;

    case STATE_SHOW_ADDRESS_QR:
      currentState = STATE_SELECT_COIN;
      break;

    case STATE_SHOW_ZPUB_QR:
      currentState = STATE_SELECT_COIN;
      break;

    case STATE_SHOW_EVM_ADDR:
      if (currentEvmAddress.length() > 0) currentState = STATE_SHOW_EVM_QR;
      break;

    case STATE_SHOW_EVM_QR:
      currentState = STATE_SHOW_EVM_ADDR;
      break;

    case STATE_SHOW_SOL_ADDR:
      if (currentSolAddress.length() > 0) currentState = STATE_SHOW_SOL_QR;
      break;

    case STATE_SHOW_SOL_QR:
      currentState = STATE_SHOW_SOL_ADDR;
      break;

    case STATE_SHOW_XRP_ADDR:
      if (currentXrpAddress.length() > 0) currentState = STATE_SHOW_XRP_QR;
      break;

    case STATE_SHOW_XRP_QR:
      currentState = STATE_SHOW_XRP_ADDR;
      break;

    case STATE_PROMPT_BLE:
      currentState = STATE_MENU_SETTINGS;
      break;

    case STATE_BLE_WAITING:
      if (millis() - bleEnteredAt < 500) break;
      stopBle();
      currentState = STATE_READY_HOME;
      break;

    case STATE_MENU_SETTINGS:
      currentState = STATE_READY_HOME;
      break;

    case STATE_SETTINGS_MENU:
      settingsMenuOption = (settingsMenuOption + 1) % 4;
      break;

    case STATE_PROMPT_VIEW_SEED:
      currentState = STATE_PROMPT_DELETE;
      break;

    case STATE_PROMPT_DELETE:
      currentState = STATE_READY_HOME;
      break;

    case STATE_CONFIRM_DELETE:
      deleteSelectionIsYes = !deleteSelectionIsYes;
      break;

    case STATE_VIEW_SEED_AUTHORIZED:
      mnemonicPage = (mnemonicPage + 1) % 4;
      if (mnemonicPage == 0) {
        clearSecretsRAM();
        currentState = STATE_READY_HOME;
      }
      break;

    case STATE_PSBT_REVIEW:
      if (psbtDestCount > 1) {
        psbtReviewDestIdx = (psbtReviewDestIdx + 1) % psbtDestCount;
        if (psbtReviewDestIdx == psbtDestCount - 1) {
          psbtAllDestsReviewed = true;
        }
        renderScreen();
      } else {
        if (bleActive) {
          sendBleData("ERROR:CANCELLED_BY_USER\n");
        }
        Serial.println("ERROR:CANCELLED_BY_USER");
        isSigningPSBT = false;
        psbtAllDestsReviewed = false;
        g_usdPriceHint = 0.0;
        currentState = bleActive ? STATE_BLE_WAITING : STATE_READY_HOME;
      }
      break;

    case STATE_MC_TX_REVIEW:
      clearSolWarmKey();
      SivarMC::zeroize(g_pendingRawTx, sizeof(g_pendingRawTx));
      g_pendingRawTxLen = 0;
      g_pendingSignType = SIGN_NONE;
      g_usdPriceHint = 0.0;
      if (bleActive) {
        sendBleData("ERROR:USER_CANCELLED\n");
      } else {
        Serial.println("ERROR:USER_CANCELLED");
      }
      currentState = bleActive ? STATE_BLE_WAITING : STATE_READY_HOME;
      break;

    case STATE_PSBT_SIGNED_SUCCESS:
      g_usdPriceHint = 0.0;
      currentState = STATE_READY_HOME;
      break;
  }
}

// ==========================================
// ACCIONES DE BOTÓN: LARGO (CONFIRMAR / ENTRAR)
// ==========================================
void handleLongPress() {
  switch (currentState) {
    case STATE_NO_WALLET: {
      if (noWalletMenuOption == 0) {
        display.clearDisplay();
        display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
        display.setCursor(12, 18);
        display.println("CREANDO SEMILLA...");
        display.setCursor(8, 36);
        display.println("Cosechando entropia");
        display.display();

        uint8_t entropy[16];
        bool ok = generateSecureEntropy(entropy, sizeof(entropy), nullptr);
        if (ok) {
          const char* m = generateMnemonic(12, entropy, sizeof(entropy));
          setupMnemonicWordsFromGenerated(m);
          secureZero(entropy, sizeof(entropy));
          flushButton();
          mnemonicPage = 0;
          currentState = STATE_SHOW_INITIAL_MNEMONIC;
        } else {
          secureZero(entropy, sizeof(entropy));
          display.clearDisplay();
          display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
          display.setCursor(14, 18);
          display.println("ERROR ENTROPIA");
          display.setCursor(10, 36);
          display.println("Fallo test NIST");
          display.display();
          delay(2500);
          currentState = STATE_NO_WALLET;
          renderScreen();
          return;
        }
      } else if (noWalletMenuOption == 1) {
        // MODO DADOS FÍSICOS (50 tiradas D6)
        g_diceRollCount = 0;
        g_diceOptionIndex = 0;
        memset(g_diceRolls, 0, sizeof(g_diceRolls));
        flushButton();
        currentState = STATE_DICE_ENTROPY;
      } else {
        // IMPORTAR SEED EXISTENTE (BIP-39)
        g_importWordIdx = 0;
        g_importPrefix[0] = '\0';
        g_importPrefixLen = 0;
        g_importCharIndex = 0;
        updateImportCandidates();
        flushButton();
        currentState = STATE_IMPORT_MNEMONIC;
      }
      break;
    }

    case STATE_DICE_ENTROPY: {
      if (g_diceOptionIndex < 6) {
        // Caras '1' a '6'
        if (g_diceRollCount < DICE_ROLLS_REQUIRED) {
          char rollChar = '1' + g_diceOptionIndex;
          g_diceRolls[g_diceRollCount++] = rollChar;
          g_diceRolls[g_diceRollCount] = '\0';
        }

        // Al alcanzar las 50 tiradas, condensar con SHA-256 y TRNG
        if (g_diceRollCount >= DICE_ROLLS_REQUIRED) {
          display.clearDisplay();
          display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
          display.setCursor(10, 16);
          display.println("CONDENSANDO DADOS...");
          display.setCursor(8, 34);
          display.println("Whitening SHA-256");
          display.display();

          uint8_t entropy[16];
          bool ok = generateSecureEntropy(entropy, sizeof(entropy), g_diceRolls);
          secureZero(g_diceRolls, sizeof(g_diceRolls));
          g_diceRollCount = 0;

          if (ok) {
            const char* m = generateMnemonic(12, entropy, sizeof(entropy));
            setupMnemonicWordsFromGenerated(m);
            secureZero(entropy, sizeof(entropy));

            flushButton();
            mnemonicPage = 0;
            currentState = STATE_SHOW_INITIAL_MNEMONIC;
          } else {
            display.clearDisplay();
            display.setCursor(8, 26);
            display.println("ERROR ENTROPIA");
            display.display();
            delay(2000);
            currentState = STATE_NO_WALLET;
          }
        }
      } else {
        // Opción 6: [ < ] Deshacer / Borrar último lanzamiento
        if (g_diceRollCount > 0) {
          g_diceRollCount--;
          g_diceRolls[g_diceRollCount] = '\0';
        } else {
          // Si el contador está en 0 y mantiene pulsado [ < ], cancela y vuelve al menú inicial
          flushButton();
          currentState = STATE_NO_WALLET;
        }
      }
      break;
    }

    case STATE_IMPORT_MNEMONIC: {
      int numL = strlen(g_nextLetters);
      bool hasOkAction = (g_candidateCount == 1 || g_exactMatchFound);

      if (g_importCharIndex < numL) {
        // Agregar letra seleccionada al prefijo
        if (g_importPrefixLen < (int)sizeof(g_importPrefix) - 1) {
          g_importPrefix[g_importPrefixLen++] = g_nextLetters[g_importCharIndex];
          g_importPrefix[g_importPrefixLen] = '\0';
          updateImportCandidates();
          int newNumL = strlen(g_nextLetters);
          if (g_candidateCount == 1 || g_exactMatchFound) {
            g_importCharIndex = newNumL + 1; // Apuntar directo a [ OK: palabra ]
          } else {
            g_importCharIndex = 0;
          }
        }
      } else if (g_importCharIndex == numL) {
        // BORRAR letra o CANCELAR si prefijo vacío
        if (g_importPrefixLen > 0) {
          g_importPrefix[--g_importPrefixLen] = '\0';
          updateImportCandidates();
          g_importCharIndex = 0;
        } else {
          currentState = STATE_NO_WALLET;
        }
      } else if (hasOkAction && g_importCharIndex == numL + 1) {
        // CONFIRMAR PALABRA SELECCIONADA
        strncpy(g_mnemonicWords[g_importWordIdx], g_importCandidate, sizeof(g_mnemonicWords[0]) - 1);
        g_mnemonicWords[g_importWordIdx][sizeof(g_mnemonicWords[0]) - 1] = '\0';
        g_importWordIdx++;
        g_importPrefix[0] = '\0';
        g_importPrefixLen = 0;
        g_importCharIndex = 0;
        updateImportCandidates();

        if (g_importWordIdx >= 12) {
          // 12 palabras ingresadas: ensamblar y validar checksum BIP-39
          g_mnemonic[0] = '\0';
          for (int i = 0; i < 12; i++) {
            strcat(g_mnemonic, g_mnemonicWords[i]);
            if (i < 11) strcat(g_mnemonic, " ");
          }

          if (checkMnemonic(g_mnemonic)) {
            display.clearDisplay();
            display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
            display.setCursor(14, 18);
            display.println("SEMILLA CORRECTA");
            display.setCursor(10, 36);
            display.println("Checksum BIP-39 OK");
            display.display();
            delay(1500);

            currentState = STATE_NOTICE_PASSPHRASE;
          } else {
            display.clearDisplay();
            display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
            display.setCursor(14, 18);
            display.println("CHECKSUM INVALIDO");
            display.setCursor(8, 36);
            display.println("Palabras no cuadran");
            display.display();
            delay(2500);

            g_importWordIdx = 0;
            g_importPrefix[0] = '\0';
            g_importPrefixLen = 0;
            g_importCharIndex = 0;
            updateImportCandidates();
            currentState = STATE_IMPORT_MNEMONIC;
          }
        }
      }
      break;
    }

    case STATE_SHOW_INITIAL_MNEMONIC:
      if (mnemonicPage == 3) {
        currentState = STATE_NOTICE_PASSPHRASE;
      } else {
        mnemonicPage++;
      }
      break;

    case STATE_NOTICE_PASSPHRASE:
      secureZero(g_inputBuffer, sizeof(g_inputBuffer));
      g_inputBufferLen = 0;
      charIndex = 0;
      currentState = STATE_INPUT_PASSPHRASE;
      break;

    case STATE_INPUT_PASSPHRASE:
      if (charIndex < charsetLen) {
        if (g_inputBufferLen < 32) {
          g_inputBuffer[g_inputBufferLen++] = charset[charIndex];
          g_inputBuffer[g_inputBufferLen] = '\0';
        }
      } else if (charIndex == charsetLen) {
        if (g_inputBufferLen < 32) {
          g_inputBuffer[g_inputBufferLen++] = ' ';
          g_inputBuffer[g_inputBufferLen] = '\0';
        }
      } else if (charIndex == charsetLen + 1) {
        if (g_inputBufferLen > 0) {
          g_inputBuffer[--g_inputBufferLen] = '\0';
        }
      } else if (charIndex == charsetLen + 2) {
        if (isSigningPassphrase) {
          // Hardening BIP-39 (Negación plausible y anti-oráculo offline):
          // No se verifica contra ningún hash en NVS para no dejar pistas a un atacante con volcado de Flash.
          // Se deriva directamente en RAM; si es errónea, fallará naturalmente con 0 firmas válidas.
          strncpy(g_passphrase, g_inputBuffer, sizeof(g_passphrase) - 1);
          g_passphrase[sizeof(g_passphrase) - 1] = '\0';
          secureZero(g_inputBuffer, sizeof(g_inputBuffer));
          g_inputBufferLen = 0;
          isSigningPassphrase = false;

          if (pendingUnlockReturnState != STATE_READY_HOME) {
            WalletState ret = pendingUnlockReturnState;
            pendingUnlockReturnState = STATE_READY_HOME;
            display.clearDisplay();
            display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
            display.setCursor(14, 18);
            display.println("DERIVANDO LLAVES...");
            display.setCursor(10, 36);
            display.println("Actualizando cuenta");
            display.display();
            deriveWalletKeys();
            clearSecretsRAM();
            currentState = ret;
            flushButton();
            renderScreen();
            return;
          }

          display.clearDisplay();
          display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
          display.setCursor(14, 18);
          display.println("DERIVANDO LLAVES...");
          display.setCursor(10, 36);
          display.println("Firmando PSBT");
          display.display();

          executePSBTSigning();
          return;
        }

        // Exigir mínimo 8 caracteres para asegurar alta entropía física de la palabra 25
        if (g_inputBufferLen < 8) {
          display.clearDisplay();
          display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
          display.setCursor(12, 20);
          display.println("PASSPHRASE CORTA");
          display.setCursor(8, 36);
          display.println("Minimo 8 caracteres!");
          display.display();
          delay(1200);
          flushButton();
          return;
        }
        strncpy(g_passphrase, g_inputBuffer, sizeof(g_passphrase) - 1);
        g_passphrase[sizeof(g_passphrase) - 1] = '\0';
        secureZero(g_inputBuffer, sizeof(g_inputBuffer));
        g_inputBufferLen = 0;
        isSettingPin = true;
        currentPinIndex = 0;
        for (int i = 0; i < 6; i++) pinDigits[i] = 0;
        currentState = STATE_SET_PIN;
      }
      break;

    case STATE_SET_PIN:
      if (currentPinIndex < 5) {
        currentPinIndex++;
      } else {
        char pinBuf[7];
        for (int i = 0; i < 6; i++) {
          pinBuf[i] = '0' + pinDigits[i];
        }
        pinBuf[6] = '\0';

        display.clearDisplay();
        display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
        display.setCursor(12, 18);
        display.println("GUARDANDO WALLET...");
        display.setCursor(10, 36);
        display.println("Cifrando con PIN");
        display.display();

        deriveWalletKeys();
        saveWalletToNVS(pinBuf);
        secureZero(pinBuf, sizeof(pinBuf));
        clearSecretsRAM(); // Hardening: Destruye inmediatamente g_mnemonic y g_passphrase de la memoria RAM
        initBleStack();
        flushButton();
        currentState = STATE_READY_HOME;
        renderScreen();
      }
      break;

    case STATE_READY_HOME:
      if (currentZpub.length() == 0) {
        wantsToViewSeed = false;
        wantsToDeleteWallet = false;
        isSigningPSBT = false;
        currentPinIndex = 0;
        for (int i = 0; i < 6; i++) pinDigits[i] = 0;
        currentState = STATE_INPUT_PIN_FOR_SEED;
      } else {
        receiveCoinOption = 0;
        currentState = STATE_SELECT_COIN;
      }
      break;

    case STATE_MENU_RECEIVE:
      receiveCoinOption = 0;
      currentState = STATE_SELECT_COIN;
      break;

    case STATE_SELECT_COIN:
      if (receiveCoinOption == 0) {
        currentAddressChange = 0;
        currentAddressIndex = 0;
        derivePublicAddress();
        currentState = STATE_SHOW_ADDRESS;
      } else if (receiveCoinOption == 1) {
        currentState = STATE_SHOW_EVM_ADDR;
      } else if (receiveCoinOption == 2) {
        currentState = STATE_SHOW_SOL_ADDR;
      } else if (receiveCoinOption == 3) {
        currentState = STATE_SHOW_XRP_ADDR;
      } else if (receiveCoinOption == 4) {
        display.clearDisplay();
        display.setCursor(16, 26);
        display.println("Generando ZPUB QR...");
        display.display();
        currentState = STATE_SHOW_ZPUB_QR;
      } else {
        currentState = STATE_READY_HOME;
      }
      break;

    case STATE_SHOW_ADDRESS:
    case STATE_SHOW_ADDRESS_QR:
      if (currentZpub.length() == 0) {
        wantsToViewSeed = false;
        currentPinIndex = 0;
        for (int i = 0; i < 6; i++) pinDigits[i] = 0;
        currentState = STATE_INPUT_PIN_FOR_SEED;
      } else {
        currentAddressIndex = (currentAddressIndex + 1) % 100;
        derivePublicAddress();
      }
      break;

    case STATE_SHOW_EVM_ADDR:
    case STATE_SHOW_SOL_ADDR:
    case STATE_SHOW_XRP_ADDR: {
      bool needsPin = (currentState == STATE_SHOW_EVM_ADDR && currentEvmAddress.length() == 0) ||
                      (currentState == STATE_SHOW_SOL_ADDR && currentSolAddress.length() == 0) ||
                      (currentState == STATE_SHOW_XRP_ADDR && currentXrpAddress.length() == 0);
      if (needsPin) {
        pendingUnlockReturnState = currentState;
        wantsToViewSeed = false;
        wantsToDeleteWallet = false;
        isSigningPSBT = false;
        currentPinIndex = 0;
        for (int i = 0; i < 6; i++) pinDigits[i] = 0;
        currentState = STATE_INPUT_PIN_FOR_SEED;
      }
      // No autorizar ZPUB desde direcciones individuales
      break;
    }

    case STATE_SHOW_EVM_QR:
    case STATE_SHOW_SOL_QR:
    case STATE_SHOW_XRP_QR:
      // No autorizar ZPUB desde direcciones individuales
      break;

    case STATE_SHOW_ZPUB_QR:
      if (currentZpub.length() == 0) {
        wantsToViewSeed = false;
        currentPinIndex = 0;
        for (int i = 0; i < 6; i++) pinDigits[i] = 0;
        currentState = STATE_INPUT_PIN_FOR_SEED;
      } else {
        // Hardening: Autorización física temporal para exportar ZPUB (ventana de 30 segundos)
        g_allowedZpubUntil = esp_timer_get_time() + 30000000ULL;
        display.clearDisplay();
        display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
        display.setCursor(14, 10);
        display.println("EXPORTAR ZPUB");
        display.drawLine(4, 20, 124, 20, SSD1306_WHITE);
        display.setCursor(10, 26);
        display.println("AUTORIZADO (30s)");
        display.setCursor(6, 40);
        display.println("Listo en PC/Signer");
        display.setCursor(6, 51);
        display.println("Ventana segura OK");
        display.display();
        delay(1800);
        flushButton();
        renderScreen();
      }
      break;

    case STATE_PROMPT_BLE:
      startBle();
      bleEnteredAt = millis();
      flushButton();
      currentState = STATE_BLE_WAITING;
      break;

    case STATE_BLE_WAITING:
      // Hardening UX (fix deadlock BLE): antes, mantener presionado aqui tambien
      // mataba la sesion (stopBle), y la ventana de exportacion (GET_ZPUB/GET_ADDR/
      // VERIFY_ADDR) solo se podia abrir en el menu ANTES de conectar. Emparejar Web
      // Bluetooth tarda mas de 30 s => exportar/auditar por BLE era imposible (catch-22).
      // NUEVO FLUJO: mantener presionado con la sesion viva abre la ventana de 30 s
      // SIN cortar BLE (renovable: re-mantener reinicia los 30 s). El click corto del
      // boton 1 sigue siendo "salir" y el boton 2 no autoriza. La propiedad de
      // seguridad NO cambia: presencia fisica deliberada + ventana corta.
      if (millis() - bleEnteredAt < 500) break; // ignorar rebote de entrada
      g_allowedZpubUntil = esp_timer_get_time() + 30000000ULL;
      display.clearDisplay();
      display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
      display.setCursor(14, 10);
      display.println("AUTH EXPORT 30s");
      display.drawLine(4, 22, 124, 22, SSD1306_WHITE);
      display.setCursor(6, 28);
      display.println("Ventana activa");
      display.setCursor(6, 40);
      display.println(bleConnected ? "BLE CONECTADO" : "BLE anunciando");
      display.setCursor(6, 52);
      display.println("Usa signer ahora");
      display.display();
      delay(1500);
      flushButton();
      // No tocar BLE: el loop redibuja BLE_WAITING con "AUTH 30s: ACTIVA!"
      break;

    case STATE_MENU_SETTINGS:
      settingsMenuOption = 0;
      currentState = STATE_SETTINGS_MENU;
      break;

    case STATE_SETTINGS_MENU:
      if (settingsMenuOption == 0) {
        saveLangPref(!g_langEn);
        display.clearDisplay();
        display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
        display.setCursor(20, 20);
        display.println(tr("IDIOMA", "LANGUAGE"));
        display.setCursor(16, 36);
        display.println(tr("Espanol activo", "English active"));
        display.display();
        delay(650);
        flushButton();
      } else if (settingsMenuOption == 1) {
        wantsToViewSeed = true;
        wantsToDeleteWallet = false;
        isSigningPSBT = false;
        currentPinIndex = 0;
        for (int i = 0; i < 6; i++) pinDigits[i] = 0;
        currentState = STATE_INPUT_PIN_FOR_SEED;
      } else if (settingsMenuOption == 2) {
        deleteSelectionIsYes = false;
        currentState = STATE_CONFIRM_DELETE;
      } else {
        currentState = STATE_READY_HOME;
      }
      break;

    case STATE_PROMPT_VIEW_SEED:
      wantsToViewSeed = true;
      wantsToDeleteWallet = false;
      isSigningPSBT = false;
      currentPinIndex = 0;
      for (int i = 0; i < 6; i++) pinDigits[i] = 0;
      currentState = STATE_INPUT_PIN_FOR_SEED;
      break;

    case STATE_PROMPT_DELETE:
      deleteSelectionIsYes = false;
      currentState = STATE_CONFIRM_DELETE;
      break;

    case STATE_CONFIRM_DELETE:
      if (!deleteSelectionIsYes) {
        currentState = STATE_READY_HOME;
      } else {
        wantsToViewSeed = false;
        wantsToDeleteWallet = true;
        isSigningPSBT = false;
        currentPinIndex = 0;
        for (int i = 0; i < 6; i++) pinDigits[i] = 0;
        currentState = STATE_INPUT_PIN_FOR_SEED;
      }
      break;

    case STATE_PSBT_REVIEW:
      if (psbtDestCount > 1 && !psbtAllDestsReviewed) {
        psbtReviewDestIdx = (psbtReviewDestIdx + 1) % psbtDestCount;
        if (psbtReviewDestIdx == psbtDestCount - 1) {
          psbtAllDestsReviewed = true;
        }
        renderScreen();
        break;
      }
      isSigningPSBT = true;
      wantsToViewSeed = false;
      wantsToDeleteWallet = false;
      currentPinIndex = 0;
      for (int i = 0; i < 6; i++) pinDigits[i] = 0;
      currentState = STATE_INPUT_PIN_FOR_SEED;
      break;

    case STATE_MC_TX_REVIEW:
      if (g_pendingSignType == SIGN_SOL_TX && g_solWarmUntilUs != 0 && esp_timer_get_time() < g_solWarmUntilUs) {
        executeMultiChainSigning();
        break;
      }
      isSigningPSBT = true;
      wantsToViewSeed = false;
      wantsToDeleteWallet = false;
      currentPinIndex = 0;
      for (int i = 0; i < 6; i++) pinDigits[i] = 0;
      currentState = STATE_INPUT_PIN_FOR_SEED;
      break;

    case STATE_PSBT_SIGNED_SUCCESS:
      currentState = STATE_READY_HOME;
      break;

    case STATE_INPUT_PIN_FOR_SEED:
      if (currentPinIndex < 5) {
        currentPinIndex++;
      } else {
        char pinBuf[7];
        for (int i = 0; i < 6; i++) {
          pinBuf[i] = '0' + pinDigits[i];
        }
        pinBuf[6] = '\0';
        
        display.clearDisplay();
        display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
        display.setCursor(16, 18);
        display.println("VERIFICANDO PIN...");
        display.setCursor(10, 36);
        display.println("Calculando PBKDF2");
        display.display();

        bool authSuccess = verifyPinAndDecrypt(pinBuf);
        secureZero(pinBuf, sizeof(pinBuf));
        flushButton();

        if (authSuccess) {
          if (wantsToDeleteWallet) {
            wantsToDeleteWallet = false;
            display.clearDisplay();
            display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
            display.setCursor(12, 18);
            display.println("BORRANDO WALLET...");
            display.setCursor(8, 36);
            display.println("Memoria formateada");
            display.display();
            delay(1500);
            clearWalletFromNVS();
            flushButton();
            currentState = STATE_NO_WALLET;
            renderScreen();
            return;
          }

          if (isSigningPSBT) {
            bool hasPass = false;
            prefs.begin("bip39_sec", true);
            hasPass = prefs.getBool("has_pass", false);
            prefs.end();

            // Si la wallet usa Passphrase y aún no está en RAM en esta sesión, pedirla
            if (hasPass && strlen(g_passphrase) == 0) {
              isSigningPassphrase = true;
              secureZero(g_inputBuffer, sizeof(g_inputBuffer));
              g_inputBufferLen = 0;
              charIndex = 0;
              currentState = STATE_INPUT_PASSPHRASE;
              display.clearDisplay();
              display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
              display.setCursor(14, 18);
              display.println("PASSPHRASE BIP-39");
              display.setCursor(10, 36);
              display.println("Ingresa tu frase");
              display.display();
              delay(1200);
              flushButton();
              renderScreen();
              return;
            }

            isSigningPSBT = false;
            executePSBTSigning();
            return;
          }

          display.clearDisplay();
          display.setCursor(14, 20);
          display.println("PIN CORRECTO!");
          display.setCursor(10, 36);
          display.println("Claves listas OK");
          display.display();
          delay(800);
          flushButton();

          if (wantsToViewSeed) {
            wantsToViewSeed = false;
            mnemonicPage = 0;
            currentState = STATE_VIEW_SEED_AUTHORIZED;
          } else if (pendingUnlockReturnState != STATE_READY_HOME) {
            prefs.begin("bip39_sec", true);
            bool hasPass = prefs.getBool("has_pass", false);
            prefs.end();
            if (hasPass && strlen(g_passphrase) == 0) {
              isSigningPassphrase = true;
              secureZero(g_inputBuffer, sizeof(g_inputBuffer));
              g_inputBufferLen = 0;
              charIndex = 0;
              currentState = STATE_INPUT_PASSPHRASE;
              display.clearDisplay();
              display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
              display.setCursor(14, 18);
              display.println("PASSPHRASE BIP-39");
              display.setCursor(10, 36);
              display.println("Ingresa tu frase");
              display.display();
              delay(1200);
              flushButton();
              renderScreen();
              return;
            }
            clearSecretsRAM();
            currentState = pendingUnlockReturnState;
            pendingUnlockReturnState = STATE_READY_HOME;
          } else {
            clearSecretsRAM();
            currentState = STATE_READY_HOME;
          }
        } else {
          pendingUnlockReturnState = STATE_READY_HOME;
          prefs.begin("bip39_sec", true);
          int attempts = prefs.getInt("failed_attempts", 0);
          prefs.end();

          display.clearDisplay();
          display.setCursor(14, 20);
          display.println("PIN INCORRECTO!");
          display.setCursor(10, 36);
          display.printf("Fallos: %d/%d\n", attempts, MAX_PIN_ATTEMPTS);
          display.display();
          delay(1500);
          flushButton();

          if (attempts >= MAX_PIN_ATTEMPTS) {
            display.clearDisplay();
            display.setCursor(10, 20);
            display.println("BLOQUEO SEGURIDAD");
            display.setCursor(10, 35);
            display.println("Borrando flash...");
            display.display();
            delay(2000);
            clearWalletFromNVS();
            flushButton();
            currentState = STATE_NO_WALLET;
            renderScreen();
            return;
          }

          if (isSigningPSBT) {
            isSigningPSBT = false;
            if (bleActive) {
              sendBleData("ERROR:WRONG_PIN\n");
              stopBle();
            }
            Serial.println("ERROR:WRONG_PIN");
            currentState = STATE_READY_HOME;
          } else if (wantsToDeleteWallet) {
            wantsToDeleteWallet = false;
            currentState = STATE_READY_HOME;
          } else {
            currentState = STATE_PROMPT_VIEW_SEED;
          }
        }
      }
      break;

    case STATE_VIEW_SEED_AUTHORIZED:
      clearSecretsRAM();
      currentState = STATE_READY_HOME;
      break;
  }
}

// ==========================================
// ACCIONES DE BOTÓN 2: CORTO (RETROCEDER / PREV)
// ==========================================
void handleButton2ShortPress() {
  switch (currentState) {
    case STATE_NO_WALLET:
      noWalletMenuOption = (noWalletMenuOption + 2) % 3; // Retroceder opción (3 - 1 = +2)
      break;

    case STATE_DICE_ENTROPY:
      g_diceOptionIndex = (g_diceOptionIndex + 6) % 7; // Retroceder cara (7 - 1 = +6)
      break;

    case STATE_IMPORT_MNEMONIC: {
      int numL = strlen(g_nextLetters);
      bool hasOkAction = (g_candidateCount == 1 || g_exactMatchFound);
      int totalItems = numL + 1 + (hasOkAction ? 1 : 0);
      if (totalItems > 0) {
        g_importCharIndex = (g_importCharIndex + totalItems - 1) % totalItems;
      }
      break;
    }

    case STATE_SHOW_INITIAL_MNEMONIC:
      mnemonicPage = (mnemonicPage + 3) % 4; // Retroceder página
      break;

    case STATE_INPUT_PASSPHRASE:
      charIndex = (charIndex + (charsetLen + 3) - 1) % (charsetLen + 3);
      break;

    case STATE_SET_PIN:
    case STATE_INPUT_PIN_FOR_SEED:
      pinDigits[currentPinIndex] = (pinDigits[currentPinIndex] + 9) % 10;
      break;

    case STATE_MENU_RECEIVE:
      currentState = STATE_READY_HOME;
      break;

    case STATE_SELECT_COIN:
      receiveCoinOption = (receiveCoinOption + 5) % 6;
      break;

    case STATE_SHOW_ADDRESS:
    case STATE_SHOW_ADDRESS_QR:
    case STATE_SHOW_ZPUB_QR:
    case STATE_SHOW_EVM_ADDR:
    case STATE_SHOW_EVM_QR:
    case STATE_SHOW_SOL_ADDR:
    case STATE_SHOW_SOL_QR:
    case STATE_SHOW_XRP_ADDR:
    case STATE_SHOW_XRP_QR:
      currentState = STATE_SELECT_COIN;
      break;

    case STATE_PROMPT_BLE:
      currentState = STATE_MENU_RECEIVE;
      break;

    case STATE_BLE_WAITING:
      if (millis() - bleEnteredAt < 500) break;
      stopBle();
      currentState = STATE_READY_HOME;
      break;

    case STATE_MENU_SETTINGS:
      currentState = STATE_PROMPT_BLE;
      break;

    case STATE_SETTINGS_MENU:
      settingsMenuOption = (settingsMenuOption + 3) % 4;
      break;

    case STATE_PROMPT_VIEW_SEED:
      currentState = STATE_PROMPT_BLE;
      break;

    case STATE_PROMPT_DELETE:
      currentState = STATE_PROMPT_VIEW_SEED;
      break;

    case STATE_CONFIRM_DELETE:
      deleteSelectionIsYes = !deleteSelectionIsYes;
      break;

    case STATE_VIEW_SEED_AUTHORIZED:
      mnemonicPage = (mnemonicPage + 3) % 4;
      break;

    case STATE_PSBT_REVIEW:
      if (bleActive) {
        sendBleData("ERROR:CANCELLED_BY_USER\n");
      }
      Serial.println("ERROR:CANCELLED_BY_USER");
      isSigningPSBT = false;
      psbtAllDestsReviewed = false;
      g_usdPriceHint = 0.0;
      currentState = bleActive ? STATE_BLE_WAITING : STATE_READY_HOME;
      break;

    case STATE_MC_TX_REVIEW:
      clearSolWarmKey();
      SivarMC::zeroize(g_pendingRawTx, sizeof(g_pendingRawTx));
      g_pendingRawTxLen = 0;
      g_pendingSignType = SIGN_NONE;
      g_usdPriceHint = 0.0;
      if (bleActive) {
        sendBleData("ERROR:USER_CANCELLED\n");
      } else {
        Serial.println("ERROR:USER_CANCELLED");
      }
      currentState = bleActive ? STATE_BLE_WAITING : STATE_READY_HOME;
      break;

    case STATE_PSBT_SIGNED_SUCCESS:
      g_usdPriceHint = 0.0;
      currentState = STATE_READY_HOME;
      break;
  }
}

// ==========================================
// ACCIONES DE BOTÓN 2: LARGO (DESHACER RÁPIDO / BORRAR / ATRÁS)
// ==========================================
void handleButton2LongPress() {
  switch (currentState) {
    case STATE_DICE_ENTROPY:
      // Deshacer de inmediato la última tirada sin tener que rotar a [ < BORRAR ]
      if (g_diceRollCount > 0) {
        g_diceRollCount--;
        g_diceRolls[g_diceRollCount] = '\0';
      } else {
        flushButton();
        currentState = STATE_NO_WALLET;
      }
      break;

    case STATE_IMPORT_MNEMONIC:
      // Borrar la última letra ingresada o cancelar si está vacío
      if (g_importPrefixLen > 0) {
        g_importPrefix[--g_importPrefixLen] = '\0';
        updateImportCandidates();
        g_importCharIndex = 0;
      } else {
        flushButton();
        currentState = STATE_NO_WALLET;
      }
      break;

    case STATE_INPUT_PASSPHRASE:
      if (g_inputBufferLen > 0) {
        g_inputBuffer[--g_inputBufferLen] = '\0';
      }
      break;

    case STATE_SET_PIN:
    case STATE_INPUT_PIN_FOR_SEED:
      if (currentPinIndex > 0) {
        currentPinIndex--;
      }
      break;

    case STATE_SHOW_ADDRESS:
    case STATE_SHOW_ADDRESS_QR:
      if (currentZpub.length() > 0) {
        if (currentAddressIndex > 0) {
          currentAddressIndex--;
        } else {
          currentAddressIndex = 99;
        }
        derivePublicAddress();
      }
      break;

    default:
      // En otros estados, pulsación larga del botón 2 también retrocede
      handleButton2ShortPress();
      break;
  }
}

// ==========================================
// RENDERIZADOR DE PANTALLA
// ==========================================
void renderScreen() {
  display.clearDisplay();
  display.setTextColor(SSD1306_WHITE);

  switch (currentState) {
    case STATE_NO_WALLET:
      display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
      display.setCursor(14, 3);
      display.println("SIVAR COLD WALLET");
      display.drawLine(8, 13, 120, 13, SSD1306_WHITE);

      if (noWalletMenuOption == 0) {
        display.setCursor(6, 16); display.println("> 1. Crear Auto");
        display.setCursor(6, 26); display.println("  2. Crear Dados");
        display.setCursor(6, 36); display.println("  3. Importar Seed");
      } else if (noWalletMenuOption == 1) {
        display.setCursor(6, 16); display.println("  1. Crear Auto");
        display.setCursor(6, 26); display.println("> 2. Crear Dados");
        display.setCursor(6, 36); display.println("  3. Importar Seed");
      } else {
        display.setCursor(6, 16); display.println("  1. Crear Auto");
        display.setCursor(6, 26); display.println("  2. Crear Dados");
        display.setCursor(6, 36); display.println("> 3. Importar Seed");
      }

      display.drawLine(8, 48, 120, 48, SSD1306_WHITE);
      display.setCursor(4, 52);
      display.println("Clic:Mover | Mant:OK");
      break;

    case STATE_DICE_ENTROPY: {
      display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
      display.setCursor(6, 3);
      display.printf("DADOS (D6): %02d/%d", g_diceRollCount, DICE_ROLLS_REQUIRED);
      display.drawLine(4, 13, 124, 13, SSD1306_WHITE);

      display.setCursor(6, 17);
      display.print("Hist: ");
      if (g_diceRollCount == 0) {
        display.print("(vacio)");
      } else {
        int startShow = (g_diceRollCount > 7) ? (g_diceRollCount - 7) : 0;
        for (int i = startShow; i < g_diceRollCount; i++) {
          display.print(g_diceRolls[i]);
          display.print(' ');
        }
      }

      int boxY = 28;
      display.drawRoundRect(18, boxY, 92, 19, 3, SSD1306_WHITE);
      if (g_diceOptionIndex < 6) {
        display.setCursor(28, boxY + 6);
        display.printf("> VALOR: %d <", g_diceOptionIndex + 1);
      } else {
        display.setCursor(20, boxY + 6);
        display.print("> [ < BORRAR ] <");
      }

      display.drawLine(4, 49, 124, 49, SSD1306_WHITE);
      display.setCursor(4, 53);
      display.println("Clic:Rotar | Mant:OK");
      break;
    }

    case STATE_IMPORT_MNEMONIC: {
      display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
      
      char hdr[22];
      snprintf(hdr, sizeof(hdr), "PALABRA [ %d/12 ]", g_importWordIdx + 1);
      display.setCursor(14, 5);
      display.println(hdr);
      display.drawLine(4, 15, 124, 15, SSD1306_WHITE);

      display.setCursor(6, 18);
      display.printf("Prefijo: %s_\n", g_importPrefix);

      display.setCursor(6, 28);
      if (g_candidateCount == 1 || g_exactMatchFound) {
        display.printf("-> %s\n", g_importCandidate);
      } else if (g_candidateCount > 1) {
        display.printf("-> %d palabras\n", g_candidateCount);
      } else {
        display.println("-> Sin coincidencias");
      }

      int numL = strlen(g_nextLetters);
      bool hasOkAction = (g_candidateCount == 1 || g_exactMatchFound);
      
      if (g_importCharIndex < numL) {
        display.setCursor(6, 39);
        display.printf("Letra: [  %c  ]\n", g_nextLetters[g_importCharIndex]);
      } else if (g_importCharIndex == numL) {
        display.setCursor(6, 39);
        if (g_importPrefixLen > 0) {
          display.println("Accion: [ BORRAR ]");
        } else {
          display.println("Accion: [ CANCELAR ]");
        }
      } else if (hasOkAction && g_importCharIndex == numL + 1) {
        char okBuf[22];
        snprintf(okBuf, sizeof(okBuf), "[ OK: %s ]", g_importCandidate);
        int xPos = (128 - (int)strlen(okBuf) * 6) / 2;
        if (xPos < 0) xPos = 0;
        display.setCursor(xPos, 39);
        display.println(okBuf);
      }

      display.drawLine(4, 50, 124, 50, SSD1306_WHITE);
      display.setCursor(4, 53);
      display.println("Clic:Mover | Mant:OK");
      break;
    }

    case STATE_SHOW_INITIAL_MNEMONIC:
    case STATE_VIEW_SEED_AUTHORIZED:
      display.setCursor(0, 0);
      display.printf("Semilla 12p (%d/3)", mnemonicPage + 1);
      display.drawLine(0, 9, 128, 9, SSD1306_WHITE);

      if (mnemonicPage == 0) {
        display.setCursor(0, 13);
        display.printf("1. %s\n2. %s\n3. %s\n4. %s", g_mnemonicWords[0], g_mnemonicWords[1], g_mnemonicWords[2], g_mnemonicWords[3]);
      } else if (mnemonicPage == 1) {
        display.setCursor(0, 13);
        display.printf("5. %s\n6. %s\n7. %s\n8. %s", g_mnemonicWords[4], g_mnemonicWords[5], g_mnemonicWords[6], g_mnemonicWords[7]);
      } else if (mnemonicPage == 2) {
        display.setCursor(0, 13);
        display.printf("9.  %s\n10. %s\n11. %s\n12. %s", g_mnemonicWords[8], g_mnemonicWords[9], g_mnemonicWords[10], g_mnemonicWords[11]);
      } else {
        display.setCursor(0, 16);
        display.println("Anotaste las 12");
        display.println("palabras en papel?");
        display.setCursor(0, 38);
        display.println("> Manten presionado");
        display.println("  para CONTINUAR");
        display.display();
        return;
      }
      display.setCursor(0, 55);
      display.println("Click: sig | Mant: avanza");
      break;

    case STATE_NOTICE_PASSPHRASE:
      display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
      display.setCursor(8, 5);
      display.println("PASSPHRASE BIP-39");
      display.drawLine(4, 15, 124, 15, SSD1306_WHITE);

      display.setCursor(6, 19);
      display.println("Palabra 25 Requerida");
      display.setCursor(6, 29);
      display.println("Protege fondos aun");
      display.setCursor(6, 39);
      display.println("si extraen el chip.");

      display.drawLine(4, 49, 124, 49, SSD1306_WHITE);
      display.setCursor(8, 52);
      display.println("> Mant: Escribir");
      break;

    case STATE_INPUT_PASSPHRASE:
      display.setCursor(7, 0);
      display.print("Palabra 25 (BIP-39)");
      display.drawLine(0, 9, 128, 9, SSD1306_WHITE);

      if (g_inputBufferLen == 0) {
        display.setCursor(10, 12);
        display.print("[Escribe tu frase]");
      } else if (g_inputBufferLen <= 18) {
        display.setCursor(2, 12);
        display.print(g_inputBuffer);
      } else {
        display.setCursor(2, 12);
        display.printf("..%s", g_inputBuffer + (g_inputBufferLen - 16));
      }

      display.drawRoundRect(0, 23, 128, 26, 3, SSD1306_WHITE);
      display.setTextSize(1);

      if (charIndex < charsetLen) {
        char c = charset[charIndex];
        display.setCursor(13, 32);
        display.printf("Caract: [   %c   ]", c);
      } else if (charIndex == charsetLen) {
        display.setCursor(7, 32);
        display.print("Accion: [ ESPACIO ]");
      } else if (charIndex == charsetLen + 1) {
        display.setCursor(7, 32);
        display.print("Accion: [  BORRAR  ]");
      } else {
        display.setCursor(16, 32);
        display.print("Accion: [  OK  ]");
      }

      display.setCursor(4, 53);
      display.print("Clic:Letra | Mant:OK");
      break;

    case STATE_SET_PIN:
    case STATE_INPUT_PIN_FOR_SEED: {
      const char* hdr = "PIN DE SEGURIDAD";
      if (currentState == STATE_SET_PIN) hdr = "CREAR PIN (6 DIG)";
      else if (g_pendingSignType == SIGN_SOL_UNLOCK) hdr = "DESBLOQUEAR SOL";
      else if (isSigningPSBT) hdr = "FIRMAR CON PIN";
      else if (wantsToDeleteWallet) hdr = "BORRAR WALLET";
      oledHeaderBar(hdr);

      display.setTextSize(2);
      for (int i = 0; i < 6; i++) {
        int x = 6 + (i * 19);
        if (i == currentPinIndex) {
          display.fillTriangle(x + 8, 14, x + 5, 18, x + 11, 18, SSD1306_WHITE);
          display.fillRoundRect(x, 20, 17, 25, 3, SSD1306_WHITE);
          display.setTextColor(SSD1306_BLACK);
        } else {
          display.drawRoundRect(x, 20, 17, 25, 3, SSD1306_WHITE);
          display.setTextColor(SSD1306_WHITE);
        }
        display.setCursor(x + 3, 25);
        display.print(pinDigits[i]);
      }
      display.setTextColor(SSD1306_WHITE);
      oledFooterBar("Clic:+1", "Mant:OK");
      break;
    }

    case STATE_READY_HOME:
      oledHeaderBar("SIVAR COLD");
      oledDrawShield(18, 32);
      display.setTextSize(1);
      display.setCursor(34, 17);
      display.print(tr("WALLET ACTIVA", "WALLET READY"));
      display.setCursor(34, 28);
      display.print("BTC EVM SOL XRP");
      display.setCursor(34, 39);
      display.printf("Seed: %s", g_hasPassphrase ? "12+Pass" : tr("12 Palab", "12 Words"));
      oledFooterBar(tr("Clic:Menu", "Clk:Menu"), tr("Mant:Dormir", "Hold:Sleep"));
      break;

    case STATE_MENU_RECEIVE:
      oledHeaderBar(tr("RECIBIR / QR", "RECEIVE / QR"));
      oledDrawCarouselArrows();
      oledDrawQr(26, 32);
      display.setCursor(44, 17);
      display.print(tr("Direcciones", "Addresses"));
      display.setCursor(44, 28);
      display.print("BTC EVM SOL");
      display.setCursor(44, 39);
      display.print("XRP & ZPUB");
      oledFooterBar(tr("Mant:Elegir", "Hold:Open"), tr("Clic:Sig", "Clk:Next"));
      break;

    case STATE_SELECT_COIN: {
      oledHeaderBar(tr("ELEGIR ACTIVO", "SELECT ASSET"));
      const char* coins[6] = {
        "Bitcoin (BTC)",
        "EVM (0x..)",
        "Solana (SPL)",
        "XRP (RLUSD)",
        tr("Exportar ZPUB", "Export ZPUB"),
        tr("< Volver", "< Back")
      };
      int startIdx = receiveCoinOption - 1;
      if (startIdx < 0) startIdx = 0;
      if (startIdx > 3) startIdx = 3;
      for (int row = 0; row < 3; row++) {
        int idx = startIdx + row;
        int y = 14 + row * 12;
        if (receiveCoinOption == idx) {
          display.fillRoundRect(2, y - 1, 124, 11, 2, SSD1306_WHITE);
          display.setTextColor(SSD1306_BLACK);
          display.setCursor(6, y + 1);
          display.print("> ");
          display.print(coins[idx]);
          display.setTextColor(SSD1306_WHITE);
        } else {
          display.setCursor(14, y + 1);
          display.print(coins[idx]);
        }
      }
      oledFooterBar(tr("Clic:Mover", "Clk:Move"), tr("Mant:Abrir", "Hold:Open"));
      break;
    }

    case STATE_SHOW_ADDRESS: {
      char hdr[20];
      if (currentAddressChange == 1) snprintf(hdr, sizeof(hdr), "BTC CAMBIO #%d", currentAddressIndex);
      else snprintf(hdr, sizeof(hdr), "BTC RECIBIR #%d", currentAddressIndex);
      oledHeaderBar(hdr);
      display.setCursor(0, 15);
      if (currentAddress.length() > 0) {
        display.println(currentAddress.substring(0, 21));
        display.println(currentAddress.substring(21));
      } else {
        display.println("Desbloquea con PIN");
        display.println("para ver direccion.");
      }
      display.setCursor(0, 41);
      display.print("Mant: #+1 (0..99)");
      oledFooterBar("Clic:Ver QR", "B2:Volver");
      break;
    }

    case STATE_SHOW_ADDRESS_QR: {
      String idxStr = "#" + String(currentAddressIndex);
      const char* tag = (currentAddressChange == 1) ? "CHG" : "ADDR";
      drawCenteredQRCode(currentAddress.c_str(), tag, idxStr.c_str());
      break;
    }

    case STATE_SHOW_ZPUB_QR:
      if (esp_timer_get_time() < g_allowedZpubUntil) {
        drawCenteredQRCode(currentZpub.c_str(), "ZPUB", "AUTH");
      } else {
        drawCenteredQRCode(currentZpub.c_str(), "ZPUB", "SYNC");
      }
      break;

    case STATE_SHOW_EVM_ADDR:
      oledHeaderBar("EVM (0x..)");
      if (currentEvmAddress.length() > 0) {
        display.setCursor(0, 16);
        display.println(currentEvmAddress.substring(0, 21));
        display.println(currentEvmAddress.substring(21));
        display.setCursor(0, 40);
        display.print("ETH/BASE/ARB/POL/BSC");
        oledFooterBar("Clic:Ver QR", "B2:Volver");
      } else {
        display.setCursor(4, 20);
        display.println("Desbloquea con PIN");
        display.setCursor(4, 32);
        display.println("para activar EVM.");
        oledFooterBar("Mant:PIN", "B2:Volver");
      }
      break;

    case STATE_SHOW_EVM_QR:
      drawCenteredQRCode(currentEvmAddress.c_str(), "EVM", "0x..");
      break;

    case STATE_SHOW_SOL_ADDR:
      oledHeaderBar("SOLANA (SPL)");
      if (currentSolAddress.length() > 0) {
        display.setCursor(0, 15);
        display.println(currentSolAddress.substring(0, 21));
        if (currentSolAddress.length() > 21) {
          display.println(currentSolAddress.substring(21, min((int)currentSolAddress.length(), 42)));
        }
        if (currentSolAddress.length() > 42) {
          display.println(currentSolAddress.substring(42));
        }
        oledFooterBar("Clic:Ver QR", "B2:Volver");
      } else {
        display.setCursor(4, 20);
        display.println("Desbloquea con PIN");
        display.setCursor(4, 32);
        display.println("para activar SOL.");
        oledFooterBar("Mant:PIN", "B2:Volver");
      }
      break;

    case STATE_SHOW_SOL_QR:
      drawCenteredQRCode(currentSolAddress.c_str(), "SOL", "SPL");
      break;

    case STATE_SHOW_XRP_ADDR:
      oledHeaderBar("XRP (RLUSD)");
      if (currentXrpAddress.length() > 0) {
        display.setCursor(0, 15);
        display.println(currentXrpAddress.substring(0, min((int)currentXrpAddress.length(), 21)));
        if (currentXrpAddress.length() > 21) {
          display.println(currentXrpAddress.substring(21));
        }
        display.setCursor(0, 40);
        display.print("XRP Ledger (r..)");
        oledFooterBar("Clic:Ver QR", "B2:Volver");
      } else {
        display.setCursor(4, 20);
        display.println("Desbloquea con PIN");
        display.setCursor(4, 32);
        display.println("para activar XRP.");
        oledFooterBar("Mant:PIN", "B2:Volver");
      }
      break;

    case STATE_SHOW_XRP_QR:
      drawCenteredQRCode(currentXrpAddress.c_str(), "XRP", "XRPL");
      break;

    case STATE_PROMPT_BLE:
      oledHeaderBar(tr("CONECTAR APP", "CONNECT APP"));
      oledDrawCarouselArrows();
      oledDrawBle(28, 32);
      display.setCursor(46, 21);
      display.print("Bluetooth");
      display.setCursor(46, 33);
      display.print(tr("Firmar/Sync", "Sign / Sync"));
      oledFooterBar(tr("Mant:Activar", "Hold:Enable"), tr("Clic:Sig", "Clk:Next"));
      break;

    case STATE_BLE_WAITING: {
      bool authActive = (esp_timer_get_time() < g_allowedZpubUntil);
      oledHeaderBar("BLUETOOTH BLE");
      oledDrawBle(18, 32);
      display.setCursor(34, 16);
      display.print("SIVAR-COLD");
      if (bleConnected) {
        display.fillRoundRect(34, 26, 62, 11, 2, SSD1306_WHITE);
        display.setTextColor(SSD1306_BLACK);
        display.setCursor(38, 28);
        display.print(tr("CONECTADO", "CONNECTED"));
        display.setTextColor(SSD1306_WHITE);
      } else {
        display.setCursor(34, 28);
        display.print(tr("Buscando app...", "Waiting app..."));
      }
      display.setCursor(34, 41);
      display.print(authActive ? "AUTH 30s: OK!" : tr("Mant: AUTH 30s", "Hold: AUTH 30s"));
      oledFooterBar(tr("Clic:Salir", "Clk:Exit"), tr("Mant:AUTH", "Hold:AUTH"));
      break;
    }

    case STATE_MENU_SETTINGS:
      oledHeaderBar(tr("AJUSTES v" SIVAR_FW_VERSION, "SETTINGS v" SIVAR_FW_VERSION));
      oledDrawCarouselArrows();
      oledDrawKey(26, 32);
      display.setCursor(44, 21);
      display.print(tr("Ajustes", "Settings"));
      display.setCursor(44, 33);
      display.print(tr("Idioma/Seed", "Lang / Seed"));
      oledFooterBar(tr("Mant:Abrir", "Hold:Open"), tr("Clic:Home", "Clk:Home"));
      break;

    case STATE_SETTINGS_MENU: {
      oledHeaderBar(tr("AJUSTES v" SIVAR_FW_VERSION, "SETTINGS v" SIVAR_FW_VERSION));
      const char* opts[4] = {
        tr("Idioma: ES", "Language: EN"),
        tr("12 Palabras", "12 Words"),
        tr("Borrar Wallet", "Wipe Wallet"),
        tr("< Volver", "< Back")
      };
      int startIdx = settingsMenuOption - 1;
      if (startIdx < 0) startIdx = 0;
      if (startIdx > 1) startIdx = 1;
      for (int row = 0; row < 3; row++) {
        int idx = startIdx + row;
        int y = 14 + row * 12;
        if (settingsMenuOption == idx) {
          display.fillRoundRect(2, y - 1, 124, 11, 2, SSD1306_WHITE);
          display.setTextColor(SSD1306_BLACK);
          display.setCursor(6, y + 1);
          display.print("> ");
          display.print(opts[idx]);
          display.setTextColor(SSD1306_WHITE);
        } else {
          display.setCursor(14, y + 1);
          display.print(opts[idx]);
        }
      }
      oledFooterBar(tr("Clic:Mover", "Clk:Move"), tr("Mant:OK", "Hold:OK"));
      break;
    }

    case STATE_PROMPT_VIEW_SEED:
      oledHeaderBar(tr("RESPALDO SEED", "SEED BACKUP"));
      oledDrawCarouselArrows();
      oledDrawKey(26, 32);
      display.setCursor(44, 21);
      display.print(tr("12 Palabras", "12 Words"));
      display.setCursor(44, 33);
      display.print(tr("Requiere PIN", "Requires PIN"));
      oledFooterBar(tr("Mant:Ver", "Hold:View"), tr("Clic:Sig", "Clk:Next"));
      break;

    case STATE_PROMPT_DELETE:
      oledHeaderBar(tr("RESET FABRICA", "FACTORY RESET"));
      oledDrawCarouselArrows();
      oledDrawTrash(26, 32);
      display.setCursor(44, 21);
      display.print(tr("Borrar Llave", "Wipe Key"));
      display.setCursor(44, 33);
      display.print("Irreversible");
      oledFooterBar(tr("Mant:Borrar", "Hold:Wipe"), tr("Clic:Home", "Clk:Home"));
      break;

    case STATE_CONFIRM_DELETE:
      oledHeaderBar(tr("CONFIRMAR BORRADO", "CONFIRM WIPE"));
      display.setCursor(10, 15);
      display.println(tr("Deseas eliminarla?", "Erase wallet?"));

      if (!deleteSelectionIsYes) {
        display.fillRoundRect(16, 27, 44, 20, 3, SSD1306_WHITE);
        display.setTextColor(SSD1306_BLACK);
        display.setTextSize(2);
        display.setCursor(28, 30);
        display.print("NO");

        display.drawRoundRect(68, 27, 44, 20, 3, SSD1306_WHITE);
        display.setTextColor(SSD1306_WHITE);
        display.setCursor(80, 30);
        display.print("SI");
      } else {
        display.drawRoundRect(16, 27, 44, 20, 3, SSD1306_WHITE);
        display.setTextColor(SSD1306_WHITE);
        display.setTextSize(2);
        display.setCursor(28, 30);
        display.print("NO");

        display.fillRoundRect(68, 27, 44, 20, 3, SSD1306_WHITE);
        display.setTextColor(SSD1306_BLACK);
        display.setTextSize(2);
        display.setCursor(80, 30);
        display.print("SI");
      }
      oledFooterBar("Clic:Cambiar", "Mant:OK");
      break;

    case STATE_PSBT_REVIEW: {
      display.clearDisplay();
      display.setTextColor(SSD1306_WHITE);
      display.setTextSize(1);

      // Título superior
      display.setCursor(2, 0);
      if (psbtHighFee) {
        display.print("!FEE ALTO! ");
      }
      display.print("CONFIRMAR BTC");
      if (psbtDestCount > 1) {
        display.printf(" [%d/%d]", psbtReviewDestIdx + 1, psbtDestCount);
      }
      display.drawLine(0, 8, 128, 8, SSD1306_WHITE);

      String curAddr = psbtDestAddress;
      uint64_t curAmount = psbtAmountSats;
      if (psbtDestCount > 1 && psbtReviewDestIdx < psbtDestCount && psbtReviewDestIdx < MAX_PSBT_DESTS) {
        curAddr = psbtDestList[psbtReviewDestIdx].address;
        curAmount = psbtDestList[psbtReviewDestIdx].amount;
      }

      char btcBuf[28];
      formatBtcFromSats(curAmount, btcBuf, sizeof(btcBuf));

      int addrLen = curAddr.length();
      if (addrLen <= 42) {
        // Formato estándar SegWit/Legacy (hasta 42 caracteres)
        display.setCursor(2, 10);
        display.print(btcBuf);
        if (g_usdPriceHint > 0.0) {
          char usdBuf[20], feeUsdBuf[16];
          formatUsdApprox(((double)curAmount / 1e8) * g_usdPriceHint, usdBuf, sizeof(usdBuf));
          formatUsdApprox(((double)psbtFeeSats / 1e8) * g_usdPriceHint, feeUsdBuf, sizeof(feeUsdBuf));
          display.setCursor(2, 18);
          display.printf("%s USD", usdBuf);
          display.setCursor(2, 26);
          display.printf("Fee:%llus (%s)%s", (unsigned long long)psbtFeeSats, feeUsdBuf, (psbtHighFee ? "!" : ""));
          int chunk1 = (addrLen < 21) ? addrLen : 21;
          display.setCursor(2, 35);
          display.print(curAddr.substring(0, chunk1));
          if (addrLen > 21) {
            int chunk2 = (addrLen < 42) ? addrLen : 42;
            display.setCursor(2, 44);
            display.print(curAddr.substring(21, chunk2));
          }
        } else {
          display.setCursor(2, 20);
          display.printf("Fee: %llu sat%s", (unsigned long long)psbtFeeSats, (psbtHighFee ? " (!)" : ""));
          int chunk1 = (addrLen < 21) ? addrLen : 21;
          display.setCursor(2, 30);
          display.print(curAddr.substring(0, chunk1));
          if (addrLen > 21) {
            int chunk2 = (addrLen < 42) ? addrLen : 42;
            display.setCursor(2, 39);
            display.print(curAddr.substring(21, chunk2));
          }
        }
      } else {
        // Formato extendido Taproot (hasta 62 caracteres)
        display.setCursor(2, 10);
        display.print(btcBuf);
        display.setCursor(2, 18);
        if (g_usdPriceHint > 0.0) {
          char usdBuf[16];
          formatUsdApprox(((double)curAmount / 1e8) * g_usdPriceHint, usdBuf, sizeof(usdBuf));
          display.printf("%s F:%llus%s", usdBuf, (unsigned long long)psbtFeeSats, (psbtHighFee ? "!" : ""));
        } else {
          display.printf("Fee: %llu sat%s", (unsigned long long)psbtFeeSats, (psbtHighFee ? " (!)" : ""));
        }

        display.setCursor(2, 27);
        display.print(curAddr.substring(0, 21));
        display.setCursor(2, 36);
        display.print(curAddr.substring(21, 42));
        int chunk3 = (addrLen < 63) ? addrLen : 63;
        display.setCursor(2, 45);
        display.print(curAddr.substring(42, chunk3));
      }

      display.drawLine(0, 53, 128, 53, SSD1306_WHITE);
      display.setCursor(2, 55);
      if (psbtDestCount > 1) {
        if (!psbtAllDestsReviewed) {
          display.print("B1:Sig dest | B2:Canc");
        } else {
          display.print("B1:Sig | Mant:Firmar");
        }
      } else {
        display.print("Clic:Canc | Mant:OK");
      }
      break;
    }

    case STATE_MC_TX_REVIEW: {
      display.clearDisplay();
      display.setTextColor(SSD1306_WHITE);
      display.setTextSize(1);
      display.setCursor(2, 0);
      if (g_pendingSignType == SIGN_EVM_TX) {
        display.printf("%s: %s", g_parsedEvmTx.chainName, g_parsedEvmTx.assetSymbol);
        display.drawLine(0, 8, 128, 8, SSD1306_WHITE);
        display.setCursor(2, 10);
        display.printf("%s %s", g_parsedEvmTx.amountStr, g_parsedEvmTx.assetSymbol);
        String dAddr = String(g_parsedEvmTx.destAddr);
        if (g_usdPriceHint > 0.0) {
          char usdBuf[20];
          formatUsdApprox(atof(g_parsedEvmTx.amountStr) * g_usdPriceHint, usdBuf, sizeof(usdBuf));
          display.setCursor(2, 18);
          display.printf("%s USD", usdBuf);
          display.setCursor(2, 26);
          display.printf("Fee: %s", g_parsedEvmTx.maxFeeStr);
          display.setCursor(2, 35);
          display.print(dAddr.substring(0, min((int)dAddr.length(), 21)));
          if (dAddr.length() > 21) {
            display.setCursor(2, 44);
            display.print(dAddr.substring(21, min((int)dAddr.length(), 42)));
          }
        } else {
          display.setCursor(2, 20);
          display.printf("Fee: %s", g_parsedEvmTx.maxFeeStr);
          display.setCursor(2, 31);
          display.print(dAddr.substring(0, min((int)dAddr.length(), 21)));
          if (dAddr.length() > 21) {
            display.setCursor(2, 41);
            display.print(dAddr.substring(21, min((int)dAddr.length(), 42)));
          }
        }
      } else if (g_pendingSignType == SIGN_SOL_TX) {
        display.printf("SOLANA: %s", g_parsedSolTx.assetSymbol);
        display.drawLine(0, 8, 128, 8, SSD1306_WHITE);
        display.setCursor(2, 10);
        display.printf("%s %s", g_parsedSolTx.amountStr, g_parsedSolTx.assetSymbol);
        String dAddr = String(g_parsedSolTx.destAddr);
        if (g_usdPriceHint > 0.0) {
          char usdBuf[20];
          formatUsdApprox(atof(g_parsedSolTx.amountStr) * g_usdPriceHint, usdBuf, sizeof(usdBuf));
          display.setCursor(2, 18);
          display.printf("%s USD", usdBuf);
          display.setCursor(2, 26);
          display.print("Fee: ~0.000005 SOL");
          display.setCursor(2, 35);
          display.print(dAddr.substring(0, min((int)dAddr.length(), 21)));
          if (dAddr.length() > 21) {
            display.setCursor(2, 44);
            display.print(dAddr.substring(21, min((int)dAddr.length(), 44)));
          }
        } else {
          display.setCursor(2, 20);
          display.print("Fee: ~0.000005 SOL");
          display.setCursor(2, 31);
          display.print(dAddr.substring(0, min((int)dAddr.length(), 21)));
          if (dAddr.length() > 21) {
            display.setCursor(2, 41);
            display.print(dAddr.substring(21, min((int)dAddr.length(), 44)));
          }
        }
      } else if (g_pendingSignType == SIGN_XRP_TX) {
        if (g_parsedXrpTx.isTrustSet) {
          display.print("XRPL: ACTIVAR RLUSD");
          display.drawLine(0, 8, 128, 8, SSD1306_WHITE);
          display.setCursor(2, 10);
          display.print("TrustLine RLUSD");
        } else {
          display.printf("XRPL: %s", g_parsedXrpTx.assetSymbol);
          display.drawLine(0, 8, 128, 8, SSD1306_WHITE);
          display.setCursor(2, 10);
          display.printf("%s %s", g_parsedXrpTx.amountStr, g_parsedXrpTx.assetSymbol);
        }
        String dAddr = String(g_parsedXrpTx.destAddr);
        if (g_usdPriceHint > 0.0 && !g_parsedXrpTx.isTrustSet) {
          char usdBuf[20];
          formatUsdApprox(atof(g_parsedXrpTx.amountStr) * g_usdPriceHint, usdBuf, sizeof(usdBuf));
          display.setCursor(2, 18);
          if (g_parsedXrpTx.hasDestTag) display.printf("%s Tag:%lu", usdBuf, (unsigned long)g_parsedXrpTx.destTag);
          else display.printf("%s USD", usdBuf);
          display.setCursor(2, 26);
          display.printf("Fee:%s XRP", g_parsedXrpTx.feeStr);
          display.setCursor(2, 35);
          display.print(dAddr.substring(0, min((int)dAddr.length(), 21)));
          if (dAddr.length() > 21) {
            display.setCursor(2, 44);
            display.print(dAddr.substring(21));
          }
        } else {
          display.setCursor(2, 20);
          if (g_parsedXrpTx.hasDestTag) display.printf("Tag:%lu Fee:%s XRP", (unsigned long)g_parsedXrpTx.destTag, g_parsedXrpTx.feeStr);
          else display.printf("Fee: %s XRP", g_parsedXrpTx.feeStr);
          display.setCursor(2, 31);
          display.print(dAddr.substring(0, min((int)dAddr.length(), 21)));
          if (dAddr.length() > 21) {
            display.setCursor(2, 41);
            display.print(dAddr.substring(21));
          }
        }
      }
      display.drawLine(0, 53, 128, 53, SSD1306_WHITE);
      display.setCursor(2, 55);
      display.print("Clic:Canc | Mant:OK");
      break;
    }

    case STATE_PSBT_SIGNED_SUCCESS:
      oledHeaderBar("FIRMADO!");
      display.drawCircle(64, 26, 11, SSD1306_WHITE);
      display.drawLine(59, 26, 62, 29, SSD1306_WHITE);
      display.drawLine(62, 29, 70, 21, SSD1306_WHITE);
      display.setCursor(10, 41);
      display.print("Transaccion enviada");
      oledFooterBar("Clic: Inicio");
      break;
  }

  display.display();
}

// ==========================================
// RENDERIZADOR QR CENTRADO Y GIGANTE
// ==========================================
static const char* g_qrLabelL1 = "";
static const char* g_qrLabelL2 = "";

void displayCenteredQRCodeOnOLED(esp_qrcode_handle_t qrcode) {
  int size = esp_qrcode_get_size(qrcode);
  
  int scale = 1;
  int quiet = 2;
  if ((size * 2) + (quiet * 2) <= SCREEN_HEIGHT) {
    scale = 2;
  } else {
    quiet = 4;
  }

  int qrPixels = size * scale;
  int totalSize = qrPixels + (quiet * 2);

  int startX = (SCREEN_WIDTH - totalSize) / 2;
  int startY = (SCREEN_HEIGHT - totalSize) / 2;
  if (startY < 0) startY = 0;

  display.fillRect(startX, startY, totalSize, totalSize, SSD1306_WHITE);

  for (int y = 0; y < size; y++) {
    for (int x = 0; x < size; x++) {
      if (esp_qrcode_get_module(qrcode, x, y)) {
        if (scale == 1) {
          display.drawPixel(startX + quiet + x, startY + quiet + y, SSD1306_BLACK);
        } else {
          display.fillRect(startX + quiet + (x * 2), startY + quiet + (y * 2), 2, 2, SSD1306_BLACK);
        }
      }
    }
  }

  display.setTextColor(SSD1306_WHITE);
  display.setTextSize(1);
  if (startX >= 26) {
    display.setCursor(3, 22);
    display.print(g_qrLabelL1);
    display.setCursor(3, 34);
    display.print(g_qrLabelL2);

    display.setCursor(SCREEN_WIDTH - 24, 22);
    display.print("SIG");
    display.setCursor(SCREEN_WIDTH - 18, 34);
    display.print(">");
  }
}

void drawCenteredQRCode(const char* text, const char* label1, const char* label2) {
  if (!text || strlen(text) == 0) {
    display.clearDisplay();
    display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
    display.setCursor(14, 8);
    display.println("DESBLOQUEO PIN");
    display.drawLine(10, 18, 118, 18, SSD1306_WHITE);
    display.setCursor(8, 25);
    display.println("Falta PIN para");
    display.setCursor(8, 35);
    display.println("activar tus QR.");
    display.setCursor(8, 49);
    display.println("> Mant: Poner PIN");
    return;
  }
  g_qrLabelL1 = label1;
  g_qrLabelL2 = label2;
  esp_qrcode_config_t cfg = {
    .display_func = displayCenteredQRCodeOnOLED,
    .max_qrcode_version = 10,
    .qrcode_ecc_level = ESP_QRCODE_ECC_LOW
  };
  esp_qrcode_generate(&cfg, text);
}

// ==========================================
// DERIVACIÓN DE CUENTAS Y DIRECCIONES
// ==========================================
void deriveWalletKeys() {
  if (strlen(g_mnemonic) == 0) return;

  {
    HDPrivateKey hd(g_mnemonic, g_passphrase);
    hd.fingerprint(g_masterFingerprint);
    g_hasMasterFingerprint = true;

    HDPrivateKey account = hd.derive("m/84'/0'/0'");

    char zpubBuf[120];
    account.xpub(zpubBuf, sizeof(zpubBuf));
    currentZpub = String(zpubBuf);

    derivePublicAddress();

    // Derivación EVM estándar BIP-44: m/44'/60'/0'/0/0 (ETH, ARB, POL, BASE, OP, BSC)
    {
      HDPrivateKey evmKey = hd.derive("m/44'/60'/0'/0/0");
      PublicKey evmPub = evmKey.publicKey();
      uint8_t kHash[32];
      SivarMC::keccak256(evmPub.point, 64, kHash);
      char eip55[43];
      SivarMC::formatEip55Address(kHash + 12, eip55, SivarMC::keccak256);
      currentEvmAddress = String(eip55);
      evmKey.wipe();
      secureZero(kHash, sizeof(kHash));
    }

    // Derivación Solana estándar SLIP-0010 Ed25519: m/44'/501'/0'/0' (Phantom / Ledger)
    {
      uint8_t bip39Seed[64];
      mnemonic_to_seed(g_mnemonic, g_passphrase, bip39Seed, NULL);
      uint8_t solPriv[32], solPub[32];
      SivarMC::deriveSolanaKeyFromBip39Seed(bip39Seed, solPriv);
      SivarMC::Ed25519::publicKeyFromSeed(solPriv, solPub);
      char solB58[48];
      SivarMC::encodeBase58(solPub, 32, solB58, sizeof(solB58));
      currentSolAddress = String(solB58);
      secureZero(bip39Seed, sizeof(bip39Seed));
      secureZero(solPriv, sizeof(solPriv));
    }

    // Derivación XRP Ledger estándar BIP-44 secp256k1: m/44'/144'/0'/0/0
    {
      HDPrivateKey xrpKey = hd.derive("m/44'/144'/0'/0/0");
      PublicKey xrpPub = xrpKey.publicKey();
      uint8_t pub33[33] = {0}, acctId[20] = {0};
      int plen = xrpPub.sec(pub33, sizeof(pub33));
      if (plen == 33) {
        hash160(pub33, 33, acctId);
        char xrpBuf[42] = {0};
        if (SivarMC::encodeXrpBase58Check(0x00, acctId, xrpBuf, sizeof(xrpBuf)) > 0) {
          currentXrpAddress = String(xrpBuf);
        }
      }
      xrpKey.wipe();
      secureZero(pub33, sizeof(pub33));
      secureZero(acctId, sizeof(acctId));
    }

    account.wipe();
    hd.wipe();
  }
}

void derivePublicAddress() {
  if (currentZpub.length() > 0) {
    // Hardening: Derivación 100% pública usando zpub, sin exponer llaves privadas en RAM
    HDPublicKey hdPub(currentZpub.c_str());
    HDPublicKey recPub = hdPub.child(currentAddressChange).child(currentAddressIndex);
    char addrBuf[90];
    recPub.segwitAddress(addrBuf, sizeof(addrBuf));
    currentAddress = String(addrBuf);
  }
}

// ==========================================
// PERSISTENCIA Y CIFRADO ROBUSTO (AES-256-CTR + HMAC-SHA256 + PBKDF2 600,000 ITER)
// ==========================================
void executeMultiChainSigning() {
  PendingSignType stype = g_pendingSignType;
  g_pendingSignType = SIGN_NONE;

  if (stype == SIGN_SOL_UNLOCK) {
    display.clearDisplay();
    display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
    display.setCursor(10, 18); display.println("SOLANA UNLOCK");
    display.setCursor(10, 36); display.println("Verificando...");
    display.display();

    String expectedZpub = currentZpub;
    // Verificar coincidencia de passphrase (anti-decoy)
    char zpubBuf[120];
    {
      HDPrivateKey root(g_mnemonic, g_passphrase);
      HDPrivateKey account = root.derive("m/84'/0'/0'");
      account.xpub(zpubBuf, sizeof(zpubBuf));
      account.wipe();
      root.wipe();
    }
    bool match = (expectedZpub.length() == 0 || String(zpubBuf) == expectedZpub);

    if (!match) {
      clearSecretsRAM();
      clearSolWarmKey();
      display.clearDisplay();
      display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
      display.setCursor(8, 18); display.println("PASSPHRASE ERROR");
      display.setCursor(8, 36); display.println("No coincide ZPUB");
      display.display();
      delay(2000);
      if (bleActive) sendBleData("ERROR:PASSPHRASE_MISMATCH\n");
      else Serial.println("ERROR:PASSPHRASE_MISMATCH");
      currentState = STATE_READY_HOME;
      flushButton();
      renderScreen();
      return;
    }

    uint8_t bip39Seed[64];
    mnemonic_to_seed(g_mnemonic, g_passphrase, bip39Seed, NULL);
    SivarMC::deriveSolanaKeyFromBip39Seed(bip39Seed, g_solWarmPriv);
    secureZero(bip39Seed, sizeof(bip39Seed));
    clearSecretsRAM();
    g_solWarmUntilUs = esp_timer_get_time() + 30000000LL; // 30s un solo uso

    if (bleActive) sendBleData("SOL_READY\n");
    else Serial.println("SOL_READY");

    display.clearDisplay();
    display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
    display.setCursor(14, 16); display.println("SOLANA LISTO");
    display.setCursor(8, 34);  display.println("Esperando TX...");
    display.display();
    currentState = STATE_READY_HOME;
    flushButton();
    return;
  }

  if (stype == SIGN_INIT_MC) {
    display.clearDisplay();
    display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
    display.setCursor(10, 18); display.println("ACTIVANDO EVM/SOL");
    display.setCursor(10, 36); display.println("Derivando claves...");
    display.display();

    String expectedZpub = currentZpub;
    deriveWalletKeys();
    bool match = (expectedZpub.length() == 0 || currentZpub == expectedZpub);
    clearSecretsRAM();

    if (!match) {
      // Passphrase no coincide con la wallet actual: restaurar zpub y no sobrescribir NVS
      currentZpub = expectedZpub;
      currentEvmAddress = "";
      currentSolAddress = "";
      currentXrpAddress = "";
      display.clearDisplay();
      display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
      display.setCursor(8, 18); display.println("PASSPHRASE ERROR");
      display.setCursor(8, 36); display.println("No coincide ZPUB");
      display.display();
      delay(2000);
      if (bleActive) sendBleData("ERROR:PASSPHRASE_MISMATCH\n");
      else Serial.println("ERROR:PASSPHRASE_MISMATCH");
      currentState = STATE_READY_HOME;
      flushButton();
      renderScreen();
      return;
    }

    prefs.begin("bip39_sec", false);
    prefs.putString("evm_addr", currentEvmAddress);
    prefs.putString("sol_addr", currentSolAddress);
    prefs.putString("xrp_addr", currentXrpAddress);
    prefs.end();

    String resp = "ACCOUNTS:" + currentZpub + "|" + currentEvmAddress + "|" + currentSolAddress + "|" + currentXrpAddress + "\n";
    if (bleActive) sendBleData(resp);
    else Serial.print(resp);

    display.clearDisplay();
    display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
    display.setCursor(10, 16); display.println("MULTI-CHAIN OK!");
    display.setCursor(8, 34);  display.println("EVM/SOL/XRP listos");
    display.display();
    delay(1500);
    currentState = STATE_READY_HOME;
    flushButton();
    renderScreen();
    return;
  }

  display.clearDisplay();
  display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
  display.setCursor(12, 18);
  display.println(stype == SIGN_EVM_TX ? "FIRMANDO EVM..." : (stype == SIGN_XRP_TX ? "FIRMANDO XRP..." : "FIRMANDO SOLANA..."));
  display.setCursor(8, 36);
  display.println("Generando firma");
  display.display();

  String outResp = "";
  bool ok = false;

  if (stype == SIGN_EVM_TX && g_pendingRawTxLen > 0) {
    HDPrivateKey root(g_mnemonic, g_passphrase);
    HDPrivateKey evmKey = root.derive("m/44'/60'/0'/0/0");
    uint8_t priv32[32], digest32[32], sig64[64];
    uint8_t pby = 0;
    evmKey.getSecret(priv32);
    SivarMC::keccak256(g_pendingRawTx, g_pendingRawTxLen, digest32);
    int res = ecdsa_sign_digest(&secp256k1, priv32, digest32, sig64, &pby, NULL);
    evmKey.wipe();
    root.wipe();
    secureZero(priv32, sizeof(priv32));
    secureZero(digest32, sizeof(digest32));
    if (res == 0) {
      char rHex[65], sHex[65];
      SivarMC::bytesToHex(sig64, 32, rHex);
      SivarMC::bytesToHex(sig64 + 32, 32, sHex);
      outResp = "SIGNED_EVM:" + String(rHex) + ":" + String(sHex) + ":" + String((int)(pby & 1)) + "\n";
      ok = true;
    }
    secureZero(sig64, sizeof(sig64));
  } else if (stype == SIGN_XRP_TX && g_pendingRawTxLen > 0) {
    HDPrivateKey root(g_mnemonic, g_passphrase);
    HDPrivateKey xrpKey = root.derive("m/44'/144'/0'/0/0");
    PublicKey xrpPub = xrpKey.publicKey();
    uint8_t priv32[32], pub33[33], acctId[20], digest32[32], sig64[64], derBuf[76];
    uint8_t pby = 0;
    xrpKey.getSecret(priv32);
    int plen = xrpPub.sec(pub33, sizeof(pub33));
    if (plen == 33 && g_parsedXrpTx.signingPubKeyOffset + 33 <= g_pendingRawTxLen) {
      hash160(pub33, 33, acctId);
      if (memcmp(acctId, g_parsedXrpTx.accountId, 20) == 0) {
        memcpy(g_pendingRawTx + g_parsedXrpTx.signingPubKeyOffset, pub33, 33);
        SivarMC::xrpSignDigest512Half(g_pendingRawTx, g_pendingRawTxLen, digest32);
        int res = ecdsa_sign_digest(&secp256k1, priv32, digest32, sig64, &pby, NULL);
        if (res == 0) {
          int derLen = ecdsa_sig_to_der(sig64, derBuf);
          if (derLen > 0 && derLen <= 72) {
            char pubHex[67], derHex[150];
            SivarMC::bytesToHex(pub33, 33, pubHex);
            SivarMC::bytesToHex(derBuf, (size_t)derLen, derHex);
            outResp = "SIGNED_XRP:" + String(pubHex) + ":" + String(derHex) + "\n";
            ok = true;
          }
        }
      }
    }
    xrpKey.wipe();
    root.wipe();
    secureZero(priv32, sizeof(priv32));
    secureZero(pub33, sizeof(pub33));
    secureZero(acctId, sizeof(acctId));
    secureZero(digest32, sizeof(digest32));
    secureZero(sig64, sizeof(sig64));
    secureZero(derBuf, sizeof(derBuf));
  } else if (stype == SIGN_SOL_TX && g_pendingRawTxLen > 0) {
    uint8_t sig64[64];
    if (g_solWarmUntilUs != 0 && esp_timer_get_time() < g_solWarmUntilUs) {
      SivarMC::Ed25519::signDetached(g_solWarmPriv, g_pendingRawTx, g_pendingRawTxLen, sig64);
      clearSolWarmKey();
    } else {
      clearSolWarmKey();
      uint8_t bip39Seed[64], solPriv[32];
      mnemonic_to_seed(g_mnemonic, g_passphrase, bip39Seed, NULL);
      SivarMC::deriveSolanaKeyFromBip39Seed(bip39Seed, solPriv);
      SivarMC::Ed25519::signDetached(solPriv, g_pendingRawTx, g_pendingRawTxLen, sig64);
      secureZero(bip39Seed, sizeof(bip39Seed));
      secureZero(solPriv, sizeof(solPriv));
    }
    char sigHex[129];
    SivarMC::bytesToHex(sig64, 64, sigHex);
    outResp = "SIGNED_SOL:" + String(sigHex) + "\n";
    ok = true;
    secureZero(sig64, sizeof(sig64));
  }

  clearSecretsRAM();
  SivarMC::zeroize(g_pendingRawTx, sizeof(g_pendingRawTx));
  g_pendingRawTxLen = 0;

  if (!ok) {
    display.clearDisplay();
    display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
    display.setCursor(14, 18); display.println("ERROR DE FIRMA");
    display.setCursor(10, 36); display.println("Fallo cripto");
    display.display();
    delay(2000);
    if (bleActive) { sendBleData("ERROR:SIGN_FAILED\n"); stopBle(); }
    else Serial.println("ERROR:SIGN_FAILED");
    currentState = STATE_READY_HOME;
    flushButton();
    return;
  }

  if (bleActive) {
    sendBleData(outResp);
    delay(300);
    stopBle();
  } else {
    Serial.print(outResp);
  }

  display.clearDisplay();
  display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
  display.setCursor(14, 10); display.println("PAGO FIRMADO!");
  display.drawLine(4, 20, 124, 20, SSD1306_WHITE);
  display.setCursor(8, 28); display.println(stype == SIGN_EVM_TX ? "Red: EVM OK" : (stype == SIGN_XRP_TX ? "Red: XRPL OK" : "Red: Solana OK"));
  display.setCursor(8, 40); display.println("Enviado con exito");
  display.setCursor(8, 51); display.println("> Click para Salir");
  display.display();

  currentState = STATE_PSBT_SIGNED_SUCCESS;
  flushButton();
}

void executePSBTSigning() {
  isSigningPSBT = false;
  isSigningPassphrase = false;
  if (g_pendingSignType == SIGN_EVM_TX || g_pendingSignType == SIGN_SOL_TX || g_pendingSignType == SIGN_XRP_TX || g_pendingSignType == SIGN_INIT_MC || g_pendingSignType == SIGN_SOL_UNLOCK) {
    executeMultiChainSigning();
    return;
  }

  display.clearDisplay();
  display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
  display.setCursor(12, 18);
  display.println("FIRMANDO RETIRO...");
  display.setCursor(8, 36);
  display.println("Generando firmas");
  display.display();

  uint8_t count = 0;
  {
    HDPrivateKey root(g_mnemonic, g_passphrase);
    count = signPSBTRobust(g_currentPsbt, root);

    // Si la cartera usa passphrase y aún no teníamos guardado el master fingerprint (mfp),
    // verificar criptográficamente que la cuenta m/84'/0'/0' coincide con currentZpub antes de persistir mfp.
    if (count > 0 && !g_hasMasterFingerprint) {
      char checkXpub[120];
      HDPrivateKey checkAccount = root.derive("m/84'/0'/0'");
      checkAccount.xpub(checkXpub, sizeof(checkXpub));
      if (currentZpub == String(checkXpub)) {
        root.fingerprint(g_masterFingerprint);
        g_hasMasterFingerprint = true;
        prefs.begin("bip39_sec", false);
        prefs.putBytes("mfp", g_masterFingerprint, 4);
        prefs.putBool("has_mfp", true);
        prefs.end();
      }
      checkAccount.wipe();
    }

    // Explicit wipe of HDPrivateKey internals
    root.wipe();
  }

  // Hardening: Zeroización inmediata de mnemónico y passphrase en memoria RAM
  clearSecretsRAM();

  if (count == 0) {
    display.clearDisplay();
    display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
    display.setCursor(14, 18);
    display.println("ERROR DE FIRMA");
    display.setCursor(10, 36);
    display.println("0 firmas validas");
    display.display();
    delay(2000);
    if (bleActive) {
      sendBleData("ERROR:ZERO_INPUTS_SIGNED\n");
      stopBle();
    }
    currentState = STATE_READY_HOME;
    flushButton();
    return;
  }

  String signedB64 = g_currentPsbt.toBase64();
  Serial.print("SIGNED_PSBT:");
  Serial.println(signedB64);

  if (bleActive) {
    sendBleData("SIGNED_PSBT:" + signedB64 + "\n");
    delay(300);
    stopBle();
  }

  display.clearDisplay();
  display.drawRect(0, 0, 128, 64, SSD1306_WHITE);
  display.setCursor(14, 10);
  display.println("PAGO FIRMADO!");
  display.drawLine(4, 20, 124, 20, SSD1306_WHITE);
  display.setCursor(8, 26);
  display.printf("Firmas OK: %d\n", count);
  display.setCursor(8, 38);
  display.println("Enviado con exito");
  display.setCursor(8, 51);
  display.println("> Click para Salir");
  display.display();

  currentState = STATE_PSBT_SIGNED_SUCCESS;
  flushButton();
}

void saveWalletToNVS(const char* pinStr) {
  // Hardening Crítico: Extraer salt e iv con TRNG de hardware activo y warm-up
  if (!bleInitialized) {
    bootloader_random_enable();
  }
  uint8_t warmup[128];
  esp_fill_random(warmup, sizeof(warmup));
  secureZero(warmup, sizeof(warmup));

  uint8_t salt[16];
  esp_fill_random(salt, sizeof(salt));

  uint8_t iv[16];
  esp_fill_random(iv, sizeof(iv));

  if (!bleInitialized) {
    bootloader_random_disable();
  }

  uint8_t aesKey[32];
  uint8_t hmacKey[32];
  // HARDENING ANTI-FUERZA-BRUTA OFFLINE (chip-off): 600k iteraciones hacen que crackear
  // un PIN de 6 digitos con GPU desde un volcado de flash pase de MINUTOS a DIAS-SEMANAS.
  // El costo se paga una sola vez al crear/desbloquear. Retrocompatible: cada wallet
  // guarda su propio kdf_iter en NVS y verifyPinAndDecrypt() usa el valor almacenado.
  deriveKeysFromPin(pinStr, strlen(pinStr), salt, aesKey, hmacKey, 600000, drawKdfProgress); // con barra de progreso en OLED

  // Hardening: En NVS SOLO se almacena el mnemónico (12 palabras) cifrado con AES-CTR y autenticado con HMAC-SHA256.
  // La Passphrase NUNCA se escribe en memoria flash persistente ni se guarda ningún hash de ella.
  // NOTA DE MODELO DE AMENAZA: el PIN solo protege el mnemónico en reposo. La passphrase BIP-39
  // es el segundo factor real: sin ella, el mnemónico crackeado deriva a una wallet VACIA.
  // Usar passphrase aleatoria de 8+ caracteres es OBLIGATORIO para fondos de largo plazo.
  size_t payloadLen = strlen(g_mnemonic);
  uint8_t encPayload[192] = {0};
  uint8_t stream_block[16] = {0};
  size_t nc_off = 0;
  uint8_t iv_copy[16];
  memcpy(iv_copy, iv, 16);

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, aesKey, 256);
  mbedtls_aes_crypt_ctr(&aes, payloadLen, &nc_off, iv_copy, stream_block,
                        (const unsigned char*)g_mnemonic, encPayload);
  mbedtls_aes_free(&aes);

  size_t macDataLen = 16 + payloadLen;
  uint8_t macData[208] = {0};
  memcpy(macData, iv, 16);
  memcpy(macData + 16, encPayload, payloadLen);

  uint8_t hmac[32];
  computeHMAC(hmacKey, 32, macData, macDataLen, hmac);
  secureZero(macData, sizeof(macData));

  bool hasPass = (strlen(g_passphrase) > 0);

  // NOTA DE SEGURIDAD (Negación plausible y anti-fuerza bruta offline):
  // NUNCA se guarda salt_pass ni hmac_pass en Flash. Sin oráculo de verificación,
  // un atacante con un volcado de Flash no puede ejecutar fuerza bruta offline por GPU.
  prefs.begin("bip39_sec", false);
  prefs.putBytes("salt", salt, 16);
  prefs.putBytes("iv", iv, 16);
  prefs.putBytes("hmac", hmac, 32);
  prefs.putBytes("enc_payload", encPayload, payloadLen);
  prefs.putInt("payload_len", payloadLen);
  prefs.putUInt("kdf_iter", 600000);
  prefs.putBool("has_pass", hasPass);
  prefs.putString("zpub", currentZpub);
  prefs.putString("addr0", currentAddress);
  prefs.putString("evm_addr", currentEvmAddress);
  prefs.putString("sol_addr", currentSolAddress);
  prefs.putString("xrp_addr", currentXrpAddress);
  prefs.putBytes("mfp", g_masterFingerprint, 4);
  prefs.putBool("has_mfp", g_hasMasterFingerprint);
  prefs.putBool("has_wallet", true);
  prefs.putInt("failed_attempts", 0);
  prefs.end();
  g_hasPassphrase = hasPass;

  secureZero(aesKey, sizeof(aesKey));
  secureZero(hmacKey, sizeof(hmacKey));
  secureZero(encPayload, sizeof(encPayload));
}

bool loadWalletFromNVS() {
  prefs.begin("bip39_sec", true);
  bool hasWallet = prefs.getBool("has_wallet", false);
  if (!hasWallet) {
    prefs.end();
    return false;
  }

  int attempts = prefs.getInt("failed_attempts", 0);
  if (attempts >= MAX_PIN_ATTEMPTS) {
    prefs.end();
    clearWalletFromNVS();
    return false;
  }

  currentZpub = prefs.getString("zpub", "");
  currentAddress = prefs.getString("addr0", "");
  currentEvmAddress = prefs.getString("evm_addr", "");
  currentSolAddress = prefs.getString("sol_addr", "");
  currentXrpAddress = prefs.getString("xrp_addr", "");
  g_hasPassphrase = prefs.getBool("has_pass", false);
  g_hasMasterFingerprint = prefs.getBool("has_mfp", false);
  if (g_hasMasterFingerprint) {
    prefs.getBytes("mfp", g_masterFingerprint, 4);
  }
  int payloadLen = prefs.getInt("payload_len", 0);
  prefs.end();

  if (currentZpub.length() > 0) {
    derivePublicAddress();
  }

  return (payloadLen > 0);
}

bool verifyPinAndDecrypt(const char* pinStr) {
  REG_SET_BIT(RTC_CNTL_BROWN_OUT_REG, RTC_CNTL_BROWN_OUT_ENA);
  prefs.begin("bip39_sec", false);
  int attempts = prefs.getInt("failed_attempts", 0);

  if (attempts >= MAX_PIN_ATTEMPTS) {
    prefs.end();
    clearWalletFromNVS();
    REG_CLR_BIT(RTC_CNTL_BROWN_OUT_REG, RTC_CNTL_BROWN_OUT_ENA);
    return false;
  }

  attempts++;
  prefs.putInt("failed_attempts", attempts);

  uint8_t salt[16];
  uint8_t iv[16];
  uint8_t storedHmac[32];
  prefs.getBytes("salt", salt, 16);
  prefs.getBytes("iv", iv, 16);
  prefs.getBytes("hmac", storedHmac, 32);
  int payloadLen = prefs.getInt("payload_len", 0);
  uint32_t kdfIter = prefs.getUInt("kdf_iter", 15000); // 15,000 para retrocompatibilidad, 60,000 nuevo
  if (payloadLen <= 0 || payloadLen > 192) {
    prefs.end();
    REG_CLR_BIT(RTC_CNTL_BROWN_OUT_REG, RTC_CNTL_BROWN_OUT_ENA);
    return false;
  }

  uint8_t encPayload[192] = {0};
  prefs.getBytes("enc_payload", encPayload, payloadLen);
  prefs.end();

  delay(attempts * 400);

  uint8_t aesKey[32];
  uint8_t hmacKey[32];
  deriveKeysFromPin(pinStr, strlen(pinStr), salt, aesKey, hmacKey, kdfIter, drawKdfProgress); // con barra de progreso en OLED

  size_t macDataLen = 16 + payloadLen;
  uint8_t macData[208] = {0};
  memcpy(macData, iv, 16);
  memcpy(macData + 16, encPayload, payloadLen);

  uint8_t calcHmac[32];
  computeHMAC(hmacKey, 32, macData, macDataLen, calcHmac);
  secureZero(macData, sizeof(macData));

  bool pinValid = constantTimeCompare(storedHmac, calcHmac, 32);

  if (!pinValid) {
    secureZero(aesKey, sizeof(aesKey));
    secureZero(hmacKey, sizeof(hmacKey));
    secureZero(calcHmac, sizeof(calcHmac));
    secureZero(encPayload, sizeof(encPayload));

    if (attempts >= MAX_PIN_ATTEMPTS) {
      clearWalletFromNVS();
    }
    REG_CLR_BIT(RTC_CNTL_BROWN_OUT_REG, RTC_CNTL_BROWN_OUT_ENA);
    return false;
  }

  prefs.begin("bip39_sec", false);
  prefs.putInt("failed_attempts", 0);
  prefs.end();

  // Buffer decPayload[193] para prevenir off-by-one con terminator nulo en payloadLen = 192
  uint8_t decPayload[193] = {0};
  uint8_t stream_block[16] = {0};
  size_t nc_off = 0;
  uint8_t iv_copy[16];
  memcpy(iv_copy, iv, 16);

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, aesKey, 256);
  mbedtls_aes_crypt_ctr(&aes, payloadLen, &nc_off, iv_copy, stream_block, encPayload, decPayload);
  mbedtls_aes_free(&aes);

  secureZero(aesKey, sizeof(aesKey));
  secureZero(hmacKey, sizeof(hmacKey));
  secureZero(calcHmac, sizeof(calcHmac));

  decPayload[payloadLen] = '\0';
  char* newlinePtr = strchr((char*)decPayload, '\n');
  if (newlinePtr != nullptr) {
    // Formato legacy: contenía mnemonic + "\n" + passphrase
    *newlinePtr = '\0';
    strncpy(g_mnemonic, (char*)decPayload, sizeof(g_mnemonic) - 1);
    g_mnemonic[sizeof(g_mnemonic) - 1] = '\0';
    strncpy(g_passphrase, newlinePtr + 1, sizeof(g_passphrase) - 1);
    g_passphrase[sizeof(g_passphrase) - 1] = '\0';
    secureZero(decPayload, sizeof(decPayload));

    // Migración automática e instantánea al nuevo esquema hardened (60k iter + passphrase fuera de flash)
    saveWalletToNVS(pinStr);
  } else {
    // Formato hardened: el payload es SOLO el mnemónico
    strncpy(g_mnemonic, (char*)decPayload, sizeof(g_mnemonic) - 1);
    g_mnemonic[sizeof(g_mnemonic) - 1] = '\0';
    secureZero(decPayload, sizeof(decPayload));
  }

  // Parsear palabras en buffers fijos g_mnemonicWords
  int wordIdx = 0;
  int startIdx = 0;
  size_t mLen = strlen(g_mnemonic);
  for (size_t i = 0; i <= mLen && wordIdx < 12; i++) {
    if (i == mLen || g_mnemonic[i] == ' ') {
      size_t wLen = i - startIdx;
      if (wLen >= sizeof(g_mnemonicWords[wordIdx])) wLen = sizeof(g_mnemonicWords[wordIdx]) - 1;
      strncpy(g_mnemonicWords[wordIdx], g_mnemonic + startIdx, wLen);
      g_mnemonicWords[wordIdx][wLen] = '\0';
      wordIdx++;
      startIdx = i + 1;
    }
  }

  // Blindaje contra corrupción de zpub/addr0/mfp en wallets con Passphrase:
  // NUNCA auto-derivar si g_hasPassphrase es true y g_passphrase está vacía (strlen == 0),
  // para no sobrescribir Flash con la clave pública de la cartera señuelo (sin passphrase).
  if ((currentZpub.length() == 0 || !g_hasMasterFingerprint || currentEvmAddress.length() == 0 || currentSolAddress.length() == 0 || currentXrpAddress.length() == 0) && (!g_hasPassphrase || strlen(g_passphrase) > 0)) {
    deriveWalletKeys();
    prefs.begin("bip39_sec", false);
    prefs.putString("zpub", currentZpub);
    prefs.putString("addr0", currentAddress);
    prefs.putString("evm_addr", currentEvmAddress);
    prefs.putString("sol_addr", currentSolAddress);
    prefs.putString("xrp_addr", currentXrpAddress);
    prefs.putBytes("mfp", g_masterFingerprint, 4);
    prefs.putBool("has_mfp", g_hasMasterFingerprint);
    prefs.end();
  }

  REG_CLR_BIT(RTC_CNTL_BROWN_OUT_REG, RTC_CNTL_BROWN_OUT_ENA);
  return true;
}

void clearWalletFromNVS() {
  prefs.begin("bip39_sec", false);
  prefs.clear();
  prefs.end();

  // Borrado físico real de todos los sectores de memoria Flash en NVS (anti-forense)
  nvs_flash_erase();
  nvs_flash_init();

  clearSecretsRAM();
  g_hasPassphrase = false;
  currentZpub = "";
  currentAddress = "";
  currentEvmAddress = "";
  currentSolAddress = "";
  currentXrpAddress = "";
  currentAddressIndex = 0;
  g_hasMasterFingerprint = false;
  memset(g_masterFingerprint, 0, 4);

  // Reinicio total inmediato para limpiar radios BLE, ADC y memoria RAM
  delay(500);
  esp_restart();
}
