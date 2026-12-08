#define SIVAR_FW_VERSION "1.3.2"
#include "esp_bt.h"
#include "soc/rtc_cntl_reg.h"
#include "soc/soc.h"
#include <Adafruit_GFX.h>
#include <Adafruit_ST7789.h>
#include <Fonts/FreeSans9pt7b.h>
#include <Fonts/FreeSansBold9pt7b.h>
#include <Fonts/FreeSansBold12pt7b.h>
#include <BLE2902.h>
#include <BLEDevice.h>
#include <BLEServer.h>
#include <BLEUtils.h>
#include <Bitcoin.h>
#include <Hash.h>
#include <PSBT.h>
#include <Preferences.h>
#include <SPI.h>
#include <bootloader_random.h>
#include <esp_sleep.h>
#include <esp_timer.h>
#include <mbedtls/aes.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha256.h>
#include <nvs_flash.h>
#include <qrcode.h>
#include "sivar_multichain.h"

extern "C" {
#include <utility/trezor/ecdsa.h>
#include <utility/trezor/secp256k1.h>
#include <utility/trezor/bip39.h>
}

// ==============================================================
// CONFIGURACIÓN DE HARDWARE: LILYGO TTGO T-DISPLAY (ESP32)
// ==============================================================
#define TFT_MOSI 19
#define TFT_SCLK 18
#define TFT_CS 5
#define TFT_DC 16
#define TFT_RST 23
#define TFT_BL 4 // Retroiluminación IPS

#define BUTTON_PIN   35  // Botón de ARRIBA (GPIO 35) -> Clic: Mover | Mantener: Seleccionar/OK
#define BUTTON_2_PIN 0   // Botón de ABAJO  (GPIO 0)  -> Clic: Retroceder | NO selecciona al mantener
#define BAT_ADC_PIN  34  // Divisor 100k/100k integrado en LilyGO T-Display
#define BAT_ADC_EN   14  // MOSFET habilitador del divisor de batería

#define SCREEN_WIDTH 240
#define SCREEN_HEIGHT 135

// Paleta oficial Sivar Cold UI v2 (16 colores RGB565)
#define COL_BLACK      0
#define COL_WHITE      1
#define COL_BLUE       2   // #0052FF
#define COL_GRAY       3   // #8B8E99
#define COL_GREEN      4   // #22CC55
#define COL_RED        5   // #F82848
#define COL_ACCENT     6   // #00C8FF
#define COL_CYAN       7   // #00C8FF
#define COL_BG         8   // #060910
#define COL_CARD       9   // #101828
#define COL_BORDER     10  // #203048
#define COL_BLUE_DARK  11  // #002266
#define COL_GREEN_DARK 12  // #083B1E
#define COL_RED_DARK   13  // #4A1018
#define COL_MUTED      14  // #586078
#define COL_AMBER      15  // #FFA400

#define COL_ORANGE  COL_BLUE
#define SSD1306_BLACK COL_BLACK
#define SSD1306_WHITE COL_WHITE
#define SSD1306_SWITCHCAPVCC 0

static const uint16_t SIVAR_PALETTE[16] = {
  0x0000, 0xFFFF, 0x029F, 0x8C71, 0x266A, 0xF949, 0x065F, 0x065F,
  0x0842, 0x10C5, 0x2189, 0x010C, 0x09E3, 0x4883, 0x5B0F, 0xFD20
};

// Doble buffer en RAM (240x135 = 32 KB) + Hardware SPI 40 MHz: sin parpadeo
class SivarTDisplay : public GFXcanvas8 {
private:
  Adafruit_ST7789 tft;
  bool initialized = false;
public:
  SivarTDisplay() : GFXcanvas8(SCREEN_WIDTH, SCREEN_HEIGHT), tft(&SPI, TFT_CS, TFT_DC, TFT_RST) {}

  bool begin(uint8_t a = 0, uint8_t b = 0, bool c = true, bool d = true) {
    (void)a; (void)b; (void)c; (void)d;
    pinMode(TFT_BL, OUTPUT);
    digitalWrite(TFT_BL, HIGH);
    SPI.begin(TFT_SCLK, -1, TFT_MOSI, TFT_CS);
    tft.init(135, 240);
    tft.setSPISpeed(40000000);
    tft.setRotation(3);
    tft.fillScreen(0x0000);
    fillScreen(COL_BLACK);
    setTextWrap(false);
    initialized = true;
    return true;
  }

  void clearDisplay() { fillScreen(COL_BG); }

  void sleepDisplay() {
    if (!initialized) return;
    tft.enableDisplay(false); // ST77XX_DISPOFF
    tft.enableSleep(true);    // ST77XX_SLPIN
    digitalWrite(TFT_BL, LOW);
    pinMode(TFT_BL, INPUT);
  }

  void display() {
    if (!initialized) return;
    uint8_t* src = getBuffer();
    if (!src) return;
    uint16_t rowBuf[SCREEN_WIDTH];
    tft.startWrite();
    tft.setAddrWindow(0, 0, SCREEN_WIDTH, SCREEN_HEIGHT);
    for (int y = 0; y < SCREEN_HEIGHT; y++) {
      const uint8_t* row = src + (y * SCREEN_WIDTH);
      for (int x = 0; x < SCREEN_WIDTH; x++) rowBuf[x] = SIVAR_PALETTE[row[x] & 0x0F];
      tft.writePixels(rowBuf, SCREEN_WIDTH, true, false);
    }
    tft.endWrite();
  }
};

// UUIDs Nordic UART Service (Estándar Web Bluetooth)
#define BLE_SERVICE_UUID           "6E400001-B5A3-F393-E0A9-E50E24DCCA9E"
#define BLE_CHARACTERISTIC_UUID_RX "6E400002-B5A3-F393-E0A9-E50E24DCCA9E"
#define BLE_CHARACTERISTIC_UUID_TX "6E400003-B5A3-F393-E0A9-E50E24DCCA9E"

SivarTDisplay display;
Preferences prefs;

// Lectura calibrada de batería (GPIO 34 + habilitador GPIO 14)
static float g_batVoltage = 0.0f;
static bool  g_batCharging = false;
static uint8_t g_batBars = 4;
static unsigned long g_lastBatReadMs = 0;

static void updateBatteryReading(bool force = false) {
  unsigned long now = millis();
  if (!force && g_lastBatReadMs != 0 && (now - g_lastBatReadMs < 5000)) return;
  g_lastBatReadMs = now;

  pinMode(BAT_ADC_EN, OUTPUT);
  analogSetPinAttenuation(BAT_ADC_PIN, ADC_11db);
  digitalWrite(BAT_ADC_EN, HIGH);
  delay(35); // >= 7*RC (50k * 0.1uF = 5ms) para estabilizar divisor 100k/100k
  (void)analogReadMilliVolts(BAT_ADC_PIN); // descartar 1ra muestra
  uint32_t sumMv = 0;
  for (int i = 0; i < 16; i++) {
    sumMv += analogReadMilliVolts(BAT_ADC_PIN);
  }
  digitalWrite(BAT_ADC_EN, LOW);

  // Divisor 1:1 (100k / 100k) -> multiplicar x2
  float v = ((float)sumMv / 16.0f) * 2.0f / 1000.0f;
  g_batVoltage = v;
  // En LilyGO T-Display, con USB-C conectado el riel sube por encima de 4.30V
  g_batCharging = (v >= 4.30f);

  if (g_batCharging || v >= 4.02f) g_batBars = 4;
  else if (v >= 3.82f)             g_batBars = 3;
  else if (v >= 3.65f)             g_batBars = 2;
  else if (v >= 3.45f)             g_batBars = 1;
  else                             g_batBars = 0;
}

static void drawBatteryIcon() {
  updateBatteryReading(false);
  // Icono limpio 20x11 px en esquina superior derecha (x=212..234, y=10..20)
  const int bx = 212;
  const int by = 10;
  const int bw = 20;
  const int bh = 11;
  uint8_t borderCol = g_batCharging ? COL_GREEN : (g_batBars <= 1 ? COL_RED : COL_WHITE);
  display.drawRect(bx, by, bw, bh, borderCol);
  display.fillRect(bx + bw, by + 3, 2, 5, borderCol); // polo positivo

  if (g_batCharging) {
    // Relleno verde + símbolo "+" / rayo de carga
    display.fillRect(bx + 2, by + 2, bw - 4, bh - 4, COL_GREEN);
    display.drawLine(bx + 9, by + 3, bx + 9, by + 7, COL_BLACK);
    display.drawLine(bx + 10, by + 3, bx + 10, by + 7, COL_BLACK);
    display.drawLine(bx + 7, by + 5, bx + 12, by + 5, COL_BLACK);
  } else {
    // 4 barritas verticales dentro del icono (3px ancho cada una, 1px separación)
    uint8_t barCol = (g_batBars >= 3) ? COL_GREEN : ((g_batBars == 2) ? COL_ACCENT : COL_RED);
    for (int i = 0; i < g_batBars && i < 4; i++) {
      display.fillRect(bx + 2 + (i * 4), by + 2, 3, bh - 4, barCol);
    }
  }
}

static void drawFontCentered(const GFXfont* font, const char* txt, int16_t centerY, uint8_t color) {
  display.setFont(font);
  display.setTextSize(1);
  display.setTextColor(color);
  int16_t x1, y1; uint16_t w, h;
  display.getTextBounds(txt, 0, 100, &x1, &y1, &w, &h);
  int16_t x = (SCREEN_WIDTH - (int16_t)w) / 2 - x1;
  if (x < 6) x = 6;
  int16_t y = centerY - (y1 - 100) - (int16_t)h / 2;
  display.setCursor(x, y);
  display.print(txt);
}

static void drawFontLeft(const GFXfont* font, const char* txt, int16_t x, int16_t baselineY, uint8_t color) {
  display.setFont(font);
  display.setTextSize(1);
  display.setTextColor(color);
  display.setCursor(x, baselineY);
  display.print(txt);
}

static void drawCenteredText(const char* txt, int16_t y, uint8_t textSize, uint8_t color) {
  display.setFont(NULL);
  display.setTextSize(textSize);
  display.setTextColor(color);
  int tw = strlen(txt) * 6 * textSize;
  int tx = (SCREEN_WIDTH - tw) / 2;
  if (tx < 6) tx = 6;
  display.setCursor(tx, y);
  display.print(txt);
}

// ==========================================
// UI v2 HELPERS: HEADER MODERNO, PILLS E ICONOS VECTORIALES
// ==========================================
static void drawBadgePill(int16_t x, int16_t y, const char* txt, uint8_t bgCol, uint8_t txtCol, uint8_t borderCol = 255) {
  display.setFont(NULL);
  display.setTextSize(1);
  int16_t w = (int16_t)strlen(txt) * 6 + 10;
  int16_t h = 15;
  display.fillRoundRect(x, y, w, h, 4, bgCol);
  if (borderCol != 255) display.drawRoundRect(x, y, w, h, 4, borderCol);
  display.setTextColor(txtCol);
  display.setCursor(x + 5, y + 4);
  display.print(txt);
}

static void drawIconShield(int16_t cx, int16_t cy, uint8_t col) {
  display.fillRoundRect(cx - 14, cy - 16, 28, 22, 6, col);
  display.fillTriangle(cx - 14, cy + 2, cx + 14, cy + 2, cx, cy + 16, col);
  // Checkmark blanco adentro
  display.drawLine(cx - 6, cy - 1, cx - 1, cy + 4, COL_WHITE);
  display.drawLine(cx - 6, cy,     cx - 1, cy + 5, COL_WHITE);
  display.drawLine(cx - 1, cy + 4, cx + 7, cy - 5, COL_WHITE);
  display.drawLine(cx - 1, cy + 5, cx + 7, cy - 4, COL_WHITE);
}

static void drawIconBluetooth(int16_t cx, int16_t cy, uint8_t col) {
  display.fillCircle(cx, cy, 17, COL_BLUE_DARK);
  display.drawCircle(cx, cy, 17, col);
  display.drawLine(cx, cy - 10, cx, cy + 10, COL_WHITE);
  display.drawLine(cx + 1, cy - 10, cx + 1, cy + 10, COL_WHITE);
  display.drawLine(cx, cy - 10, cx + 6, cy - 5, COL_WHITE);
  display.drawLine(cx + 6, cy - 5, cx - 5, cy + 5, COL_WHITE);
  display.drawLine(cx - 5, cy - 5, cx + 6, cy + 5, COL_WHITE);
  display.drawLine(cx + 6, cy + 5, cx, cy + 10, COL_WHITE);
}

static void drawIconKey(int16_t cx, int16_t cy, uint8_t col) {
  display.fillCircle(cx, cy, 17, COL_BLUE_DARK);
  display.drawCircle(cx, cy, 17, col);
  display.drawCircle(cx - 5, cy, 5, COL_WHITE);
  display.drawCircle(cx - 5, cy, 4, COL_WHITE);
  display.drawLine(cx, cy, cx + 10, cy, COL_WHITE);
  display.drawLine(cx, cy + 1, cx + 10, cy + 1, COL_WHITE);
  display.drawLine(cx + 6, cy + 1, cx + 6, cy + 5, COL_WHITE);
  display.drawLine(cx + 9, cy + 1, cx + 9, cy + 4, COL_WHITE);
}

static void drawIconTrash(int16_t cx, int16_t cy) {
  display.fillCircle(cx, cy, 17, COL_RED_DARK);
  display.drawCircle(cx, cy, 17, COL_RED);
  display.drawLine(cx - 8, cy - 6, cx + 8, cy - 6, COL_WHITE);
  display.drawRect(cx - 3, cy - 9, 6, 3, COL_WHITE);
  display.drawRoundRect(cx - 6, cy - 5, 12, 13, 2, COL_WHITE);
  display.drawLine(cx - 2, cy - 2, cx - 2, cy + 5, COL_WHITE);
  display.drawLine(cx + 2, cy - 2, cx + 2, cy + 5, COL_WHITE);
}

static void drawIconQr(int16_t cx, int16_t cy, uint8_t col) {
  display.fillCircle(cx, cy, 17, COL_BLUE_DARK);
  display.drawCircle(cx, cy, 17, col);
  display.drawRect(cx - 8, cy - 8, 6, 6, COL_WHITE);
  display.fillRect(cx - 6, cy - 6, 2, 2, COL_WHITE);
  display.drawRect(cx + 2, cy - 8, 6, 6, COL_WHITE);
  display.fillRect(cx + 4, cy - 6, 2, 2, COL_WHITE);
  display.drawRect(cx - 8, cy + 2, 6, 6, COL_WHITE);
  display.fillRect(cx - 6, cy + 4, 2, 2, COL_WHITE);
  display.fillRect(cx + 2, cy + 2, 2, 2, COL_ACCENT);
  display.fillRect(cx + 6, cy + 2, 2, 2, COL_WHITE);
  display.fillRect(cx + 4, cy + 4, 2, 2, COL_WHITE);
  display.fillRect(cx + 2, cy + 6, 2, 2, COL_WHITE);
  display.fillRect(cx + 6, cy + 6, 2, 2, COL_ACCENT);
}

static void drawFrameAndHeader(const char* title, uint8_t accent = COL_BLUE) {
  // Barra superior limpia estilo hardware wallet moderna
  display.fillRect(0, 0, SCREEN_WIDTH, 26, COL_CARD);
  display.fillRect(0, 0, 4, 26, accent);
  display.drawFastHLine(0, 26, SCREEN_WIDTH, COL_BORDER);
  display.setFont(&FreeSansBold9pt7b);
  display.setTextSize(1);
  display.setTextColor(COL_WHITE);
  display.setCursor(11, 18);
  display.print(title);
  drawBatteryIcon();
  display.setFont(NULL);
  display.setTextSize(1);
}

static void drawDualFooter(const char* leftTxt, uint8_t leftBg, uint8_t leftTxtCol,
                           const char* rightTxt, uint8_t rightBg, uint8_t rightTxtCol) {
  display.fillRect(0, 113, SCREEN_WIDTH, 22, COL_CARD);
  display.drawFastHLine(0, 113, SCREEN_WIDTH, COL_BORDER);
  display.setFont(NULL);
  display.setTextSize(1);
  if (leftTxt && leftTxt[0]) {
    int16_t w = (int16_t)strlen(leftTxt) * 6 + 10;
    if (w > 116) w = 116;
    display.fillRoundRect(5, 116, w, 16, 4, leftBg);
    display.setTextColor(leftTxtCol);
    display.setCursor(10, 120);
    display.print(leftTxt);
  }
  if (rightTxt && rightTxt[0]) {
    int16_t w = (int16_t)strlen(rightTxt) * 6 + 10;
    if (w > 116) w = 116;
    int16_t rx = SCREEN_WIDTH - w - 5;
    display.fillRoundRect(rx, 116, w, 16, 4, rightBg);
    display.setTextColor(rightTxtCol);
    display.setCursor(rx + 5, 120);
    display.print(rightTxt);
  }
}

static void drawFooterHint(const char* hint, uint8_t accent = COL_BLUE) {
  (void)accent;
  display.fillRect(0, 114, SCREEN_WIDTH, 21, COL_CARD);
  display.drawFastHLine(0, 114, SCREEN_WIDTH, COL_BORDER);
  drawCenteredText(hint, 121, 1, COL_GRAY);
}

static void showToast(const char* title, const char* line1, const char* line2 = nullptr, uint8_t accent = COL_BLUE) {
  display.clearDisplay();
  drawFrameAndHeader(title, accent);
  if (line2 && line2[0] != '\0') {
    drawFontCentered(&FreeSans9pt7b, line1, 60, COL_WHITE);
    drawFontCentered(&FreeSans9pt7b, line2, 86, COL_GRAY);
  } else {
    drawFontCentered(&FreeSans9pt7b, line1, 72, COL_WHITE);
  }
  display.setFont(NULL);
  display.display();
}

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

void executeMultiChainSigning();

WalletState currentState = STATE_NO_WALLET;
int receiveCoinOption = 0; // 0: BTC, 1: EVM, 2: SOL, 3: ZPUB, 4: Volver

// Menú y variables para creación / importación
int noWalletMenuOption =
    0;                   // 0: Crear Auto, 1: Crear con Dados, 2: Importar Seed
int g_importWordIdx = 0; // 0..11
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

// Datos en RAM (Hardening: Buffers fijos en RAM con zeroización estricta, sin
// Arduino String para secretos)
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

// Teclado arcade Passphrase (Hardening: soporte de mayúsculas, minúsculas,
// números y símbolos para alta entropía)
const char charset[] =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_@.!#";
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
const unsigned long AUTO_SLEEP_MS = 120000UL; // 2 minutos de inactividad → Deep Sleep
unsigned long lastActivityMs = 0;
void enterDeepSleep();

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
extern "C" const char *const *mnemonic_wordlist(void);
void deriveWalletKeys();
void derivePublicAddress();
void saveWalletToNVS(const char *pinStr);
bool loadWalletFromNVS();
void clearWalletFromNVS();
bool verifyPinAndDecrypt(const char *pinStr);
void drawCenteredQRCode(const char *text, const char *label1,
                        const char *label2);
void secureZero(void *v, size_t n);
void feedButtonJitter();
void initBleStack();
bool nistHealthCheck(const uint8_t *data, size_t len);
void setupMnemonicWordsFromGenerated(const char *m);
bool constantTimeCompare(const uint8_t *a, const uint8_t *b, size_t len);
void clearSecretsRAM();
void executePSBTSigning();
bool computeHMAC(const uint8_t *key, size_t keyLen, const uint8_t *data,
                 size_t dataLen, uint8_t *outMac);
bool deriveKeysFromPin(const char *pinStr, size_t pinLen, const uint8_t *salt,
                       uint8_t *outAesKey, uint8_t *outHmacKey,
                       uint32_t iterations);
bool generateSecureEntropy(uint8_t *outEntropy, size_t len,
                           const char *optionalDiceStr = nullptr);
void handleIncomingCommand(String cmd, bool fromBle);
bool parseIncomingPSBT(const String &b64);
void startBle();
void stopBle();
void sendBleData(const String &str);

// ==========================================
// FUNCIONES DE SEGURIDAD CRIPTOGRÁFICA
// ==========================================
void secureZero(void *v, size_t n) {
  if (v == nullptr || n == 0)
    return;
  mbedtls_platform_zeroize(v, n);
}

void feedButtonJitter() {
  if (!g_jitter_ctx_inited)
    return;
  int64_t t = esp_timer_get_time();
  uint32_t c = esp_cpu_get_cycle_count();
  mbedtls_sha256_update(&g_jitter_ctx, (const unsigned char *)&t, sizeof(t));
  mbedtls_sha256_update(&g_jitter_ctx, (const unsigned char *)&c, sizeof(c));
}

bool constantTimeCompare(const uint8_t *a, const uint8_t *b, size_t len) {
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

bool computeHMAC(const uint8_t *key, size_t keyLen, const uint8_t *data,
                 size_t dataLen, uint8_t *outMac) {
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  const mbedtls_md_info_t *md_info =
      mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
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
// PANTALLA DE PROGRESO PBKDF2 (UX: el desbloqueo/creacion con 600k iter toma
// ~30-40s; sin feedback el usuario cree que se congelo y resetea el dispositivo
// en medio del calculo)
// ==========================================
void drawKdfProgress(uint32_t done, uint32_t total) {
  static uint32_t lastDrawn = 0xFFFFFFFF;
  if (total == 0) {
    lastDrawn = 0xFFFFFFFF;
    return;
  }
  uint32_t pct = (uint32_t)(((uint64_t)done * 100) / total);
  if (pct == lastDrawn && pct != 0 && pct != 100) return;
  lastDrawn = pct;
  display.clearDisplay();
  drawFrameAndHeader(tr("GENERANDO CLAVES", "DERIVING KEYS"), COL_BLUE);
  drawCenteredText(tr("No apagues el equipo", "Do not power off"), 36, 1, COL_GRAY);
  char pctBuf[12];
  snprintf(pctBuf, sizeof(pctBuf), "%u%%", (unsigned int)pct);
  drawFontCentered(&FreeSansBold12pt7b, pctBuf, 68, COL_WHITE);
  int barW = (int)((pct * 196) / 100);
  display.drawRoundRect(20, 96, 200, 16, 4, COL_BLUE);
  if (barW > 0) {
    display.fillRoundRect(22, 98, barW, 12, 3, COL_ACCENT);
  }
  display.setFont(NULL);
  display.display();
}

// PBKDF2-HMAC-SHA256 troceado con callback de progreso.
// MATEMATICAMENTE IDENTICO al estandar RFC 2898 / mbedtls_pkcs5 (validado
// contra hashlib.pbkdf2_hmac con 5 vectores de prueba antes de integrar). El
// troceo solo agrega el callback y delay(1) de yield: el output es bit a bit el
// mismo.
static bool pbkdf2Sha256Progress(const unsigned char *pw, size_t pwLen,
                                 const uint8_t *salt, uint16_t saltLen,
                                 uint32_t iterations, uint8_t *out64,
                                 void (*progressCb)(uint32_t, uint32_t)) {
  if (pw == nullptr || salt == nullptr || out64 == nullptr || iterations < 1)
    return false;
  mbedtls_md_context_t h;
  mbedtls_md_init(&h);
  if (mbedtls_md_setup(&h, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1) !=
      0) {
    mbedtls_md_free(&h);
    return false;
  }
  const uint32_t CHUNK =
      30000; // ~24 actualizaciones de pantalla en total (600k x 2 bloques)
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
        mbedtls_md_hmac_finish(&h, U) != 0) {
      ok = false;
      break;
    }
    memcpy(T, U, 32);
    for (uint32_t c = 2; c <= iterations && ok; c++) {
      if (mbedtls_md_hmac_starts(&h, pw, pwLen) != 0 ||
          mbedtls_md_hmac_update(&h, U, 32) != 0 ||
          mbedtls_md_hmac_finish(&h, U) != 0) {
        ok = false;
        break;
      }
      for (int i = 0; i < 32; i++)
        T[i] ^= U[i];
      if ((c % CHUNK) == 0) {
        if (progressCb)
          progressCb(((uint32_t)(block - 1) * iterations) + c, totalOps);
        delay(1); // yield del watchdog mientras el usuario ve el progreso
      }
    }
    if (ok)
      memcpy(out64 + ((block - 1) * 32), T, 32);
  }
  secureZero(U, sizeof(U));
  secureZero(T, sizeof(T));
  secureZero(saltBlock, sizeof(saltBlock));
  mbedtls_md_free(&h);
  return ok;
}

bool deriveKeysFromPin(const char *pinStr, size_t pinLen, const uint8_t *salt,
                       uint8_t *outAesKey, uint8_t *outHmacKey,
                       uint32_t iterations,
                       void (*progressCb)(uint32_t, uint32_t) = nullptr) {
  uint8_t derived[64] = {0};
  bool ok = pbkdf2Sha256Progress((const unsigned char *)pinStr, pinLen, salt,
                                 16, iterations, derived, progressCb);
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
bool nistHealthCheck(const uint8_t *data, size_t len) {
  if (data == nullptr || len == 0)
    return false;

  // 1. Descartar bloques triviales (todo 0x00 o todo 0xFF)
  bool allZeros = true;
  bool allOnes = true;
  for (size_t i = 0; i < len; i++) {
    if (data[i] != 0x00)
      allZeros = false;
    if (data[i] != 0xFF)
      allOnes = false;
  }
  if (allZeros || allOnes)
    return false;

  // 2. Repetition Count Test: Rechazar si hay 4 o más bytes consecutivos
  // idénticos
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
void setupMnemonicWordsFromGenerated(const char *m) {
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
      if (wLen >= sizeof(g_mnemonicWords[wordIdx]))
        wLen = sizeof(g_mnemonicWords[wordIdx]) - 1;
      strncpy(g_mnemonicWords[wordIdx], g_mnemonic + startIdx, wLen);
      g_mnemonicWords[wordIdx][wLen] = '\0';
      wordIdx++;
      startIdx = i + 1;
    }
  }

  // Sobrescribir el buffer estático interno de uBitcoin con ceros
  // (anti-remanencia de secretos en RAM)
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
bool generateSecureEntropy(uint8_t *outEntropy, size_t len,
                           const char *optionalDiceStr) {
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
      // T-Display: GPIO 35 es el boton de ARRIBA -> NO usar analogRead en 35
      int a1 = analogRead(36);
      int a2 = analogRead(37);
      int a3 = analogRead(38);
      int a4 = analogRead(39);
#endif

      mbedtls_sha256_update(&sha_ctx, (const unsigned char *)&ccount,
                            sizeof(ccount));
      mbedtls_sha256_update(&sha_ctx, (const unsigned char *)&t, sizeof(t));
      mbedtls_sha256_update(&sha_ctx, (const unsigned char *)&a1, sizeof(a1));
      mbedtls_sha256_update(&sha_ctx, (const unsigned char *)&a2, sizeof(a2));
      mbedtls_sha256_update(&sha_ctx, (const unsigned char *)&a3, sizeof(a3));
      mbedtls_sha256_update(&sha_ctx, (const unsigned char *)&a4, sizeof(a4));
      delayMicroseconds(25);
    }

    // Incorporar el jitter acumulado de todos los clics y liberaciones desde
    // boot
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
      mbedtls_sha256_update(&sha_ctx, (const unsigned char *)optionalDiceStr,
                            strlen(optionalDiceStr));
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
      Serial.println(
          "[ENTROPY WARN] NIST health check fallo, remuestreando...");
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
  const char *const *words = mnemonic_wordlist();
  g_candidateCount = 0;
  g_importCandidate[0] = '\0';
  g_exactMatchFound = false;

  bool letterSeen[26] = {false};
  int nextLetterCount = 0;

  for (int i = 0; i < 2048; i++) {
    const char *w = words[i];
    if (g_importPrefixLen == 0 ||
        strncmp(w, g_importPrefix, g_importPrefixLen) == 0) {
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
// DECODIFICADOR UNIVERSAL DE DIRECCIONES (BIP-173 Bech32 y BIP-350 Bech32m
// Taproot)
// ==========================================
static uint32_t bech32_polymod_calc(const uint8_t *values, size_t len) {
  uint32_t chk = 1;
  static const uint32_t gen[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa,
                                  0x3d4233dd, 0x2a1462b3};
  for (size_t i = 0; i < len; ++i) {
    uint8_t top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ values[i];
    for (size_t k = 0; k < 5; ++k) {
      if ((top >> k) & 1)
        chk ^= gen[k];
    }
  }
  return chk;
}

String formatTxOutAddress(const TxOut &out) {
  String uAddr = out.address(&Mainnet);
  if (uAddr.length() > 0)
    return uAddr;

  if (!out.scriptPubkey.scriptArray || out.scriptPubkey.scriptLen == 0)
    return "";
  const uint8_t *s = out.scriptPubkey.scriptArray;
  size_t len = out.scriptPubkey.scriptLen;

  // Native SegWit v0 (P2WPKH: 22b, P2WSH: 34b) o Taproot v1 (P2TR / BIP-341:
  // 34b, 0x51 0x20)
  if ((len == 22 && s[0] == 0x00 && s[1] == 0x14) ||
      (len == 34 && s[0] == 0x00 && s[1] == 0x20) ||
      (len == 34 && s[0] == 0x51 && s[1] == 0x20)) {
    uint8_t witver = (s[0] == 0x51) ? 1 : 0;
    const uint8_t *witprog = s + 2;
    size_t witprog_len = s[1];

    static const char *b32_chars = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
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
    for (size_t i = 0; i < datalen; i++)
      values[val_len++] = data[i];
    for (size_t i = 0; i < 6; i++)
      values[val_len++] = 0;

    uint32_t poly = bech32_polymod_calc(values, val_len);
    poly ^= (witver == 0) ? 1 : 0x2bc830a3; // BIP-173 (v0) usa 1, BIP-350 (v1
                                            // Taproot) usa 0x2bc830a3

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
    if (s[k] < 0x10)
      hexStr += "0";
    hexStr += String(s[k], HEX);
  }
  return "Sc:" + hexStr;
}

// ==========================================
// PARSER Y VERIFICACIÓN CRIPTOGRÁFICA DE PSBT
// ==========================================
bool parseIncomingPSBT(const String &b64) {
  PSBT tempPsbt;
  size_t parsed = tempPsbt.parseBase64(b64);
  if (!tempPsbt.isValid() || tempPsbt.tx.outputsNumber == 0) {
    return false;
  }

  // Hardening Crítico: No sobrescribir variables globales prematuramente.
  // Todo el análisis y validación se realiza sobre variables temporales
  // locales.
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
      // 1. Verificación criptográfica instantánea vía metadatos BIP-174
      // (PSBT_OUT_BIP32_DERIVATION)
      if (tempPsbt.txOutsMeta != nullptr &&
          tempPsbt.txOutsMeta[i].derivationsLen > 0 &&
          tempPsbt.txOutsMeta[i].derivations != nullptr) {
        for (size_t j = 0; j < tempPsbt.txOutsMeta[i].derivationsLen; j++) {
          uint32_t *deriv = tempPsbt.txOutsMeta[i].derivations[j].derivation;
          size_t derivLen = tempPsbt.txOutsMeta[i].derivations[j].derivationLen;
          if (deriv == nullptr)
            continue;

          // Verificación de Master Fingerprint: previene falsos positivos en
          // transacciones CoinJoin/PayJoin
          bool isOurFingerprint = false;
          if (g_hasMasterFingerprint) {
            if (memcmp(tempPsbt.txOutsMeta[i].derivations[j].fingerprint,
                       g_masterFingerprint, 4) == 0) {
              isOurFingerprint = true;
            }
          } else {
            isOurFingerprint = true;
          }

          bool claimsChange = false;
          uint32_t childIdx = 0;

          // Ruta completa BIP-84: m/84'/0'/0'/1/<idx> (0x80000054 = 84',
          // 0x80000000 = 0')
          if (derivLen == 5 && deriv[0] == 0x80000054 &&
              deriv[1] == 0x80000000 && deriv[2] == 0x80000000 &&
              deriv[3] == 1) {
            claimsChange = true;
            childIdx = deriv[4];
          } else if (derivLen == 2 && deriv[0] == 1) {
            // Ruta relativa desde la cuenta: 1/<idx>
            claimsChange = true;
            childIdx = deriv[1];
          }

          if (claimsChange) {
            // Hardening: El índice de cambio debe ser no-hardened (<
            // 0x80000000)
            if (childIdx >= 0x80000000) {
              Serial.println(
                  "[ALERTA] Índice de cambio hardened inválido en metadato!");
              return false;
            }

            // REGLA CRÍTICA DE SEGURIDAD: Validación cruzada de scriptPubKey
            // P2WPKH Nunca confiamos en el metadato solo; derivamos
            // criptográficamente el script P2WPKH real de nuestra semilla y lo
            // comparamos byte por byte con el destino del output.
            Script expectedScript = changeBranch.child(childIdx).script(P2WPKH);
            if (tempPsbt.tx.txOuts[i].scriptPubkey == expectedScript) {
              isChange = true;
              break;
            } else if (isOurFingerprint) {
              // Intento de spoofing: el metadato afirma tener nuestro
              // fingerprint y ser nuestro vuelto, pero el scriptPubkey real es
              // de un atacante. Rechazo inmediato de seguridad!
              Serial.printf("[ALERTA DE SEGURIDAD] Output %d falsifica "
                            "metadato de cambio!\n",
                            (int)i);
              return false;
            }
          }
        }
      }

      // 2. Fallback (0..99) de escaneo dinámico solo si no traía metadatos de
      // derivación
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
        Serial.printf(
            "[ALERTA] Transaccion excede el maximo de salidas externas (%d)!\n",
            MAX_PSBT_DESTS);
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

  // Alerta de comisión excesiva (mayor al monto a enviar o superior a 200,000
  // sats)
  if (tempFeeSats > tempAmountSats || tempFeeSats > 200000) {
    tempHighFee = true;
  }

  // ASIGNACIÓN ATÓMICA FINAL: Únicamente cuando todas las validaciones pasaron
  // sin fallo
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

uint8_t signPSBTRobust(PSBT &psbt, const HDPrivateKey &root) {
  if (psbt.txInsMeta == nullptr)
    return 0;
  uint8_t counter = 0;

  {
    HDPrivateKey account = root.derive("m/84'/0'/0'");

    for (size_t i = 0; i < psbt.tx.inputsNumber; i++) {
      bool signedInput = false;

      // 1. Derivaciones explícitas del PSBT (BIP-174)
      if (psbt.txInsMeta[i].derivationsLen > 0 &&
          psbt.txInsMeta[i].derivations != nullptr) {
        for (size_t j = 0; j < psbt.txInsMeta[i].derivationsLen; j++) {
          uint32_t *deriv = psbt.txInsMeta[i].derivations[j].derivation;
          size_t derivLen = psbt.txInsMeta[i].derivations[j].derivationLen;
          if (deriv == nullptr)
            continue;

          bool validPath = false;
          uint32_t change = 0;
          uint32_t idx = 0;

          // Restricción estricta de ruta: SOLO m/84'/0'/0'/[0|1]/<unhardened>
          if (derivLen == 5 && deriv[0] == 0x80000054 &&
              deriv[1] == 0x80000000 && deriv[2] == 0x80000000) {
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
              // BIP-143: Para un input SegWit v0 (P2WPKH), el scriptCode para
              // sigHashSegwit es P2PKH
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

          if (signedInput)
            break;
        }
      }

      // 2. Búsqueda automática por dirección BIP-84 (0/x y 1/x) si no traía
      // metadatos de derivación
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

            if (signedInput)
              break;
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
    if (fromBle)
      sendBleData("PONG\n");
    else
      Serial.println("PONG");
    return;
  }

  if (cmd.equalsIgnoreCase("GET_VERSION")) {
    String vResp = String("VERSION:") + SIVAR_FW_VERSION + "\n";
    if (fromBle) sendBleData(vResp.c_str());
    else Serial.print(vResp);
    return;
  }
  // Hardening: Bloqueo estricto de activación remota de BLE. Requiere
  // confirmación física en el botón.
  if (cmd.equalsIgnoreCase("BLE_ON") || cmd.equalsIgnoreCase("BLE_OFF")) {
    if (fromBle)
      sendBleData("ERROR:PHYSICAL_CONFIRMATION_REQUIRED\n");
    else
      Serial.println("ERROR:PHYSICAL_CONFIRMATION_REQUIRED");
    return;
  }
  // Hardening: Exportación de ZPUB protegida. Requiere autorización física
  // explícita en pantalla (30s).
  if (cmd.equalsIgnoreCase("GET_ZPUB")) {
    if (esp_timer_get_time() > g_allowedZpubUntil) {
      if (fromBle)
        sendBleData("ERROR:NO_AUTH\n");
      else
        Serial.println("ERROR:NO_AUTH");
      return;
    }
    if (currentZpub.length() > 0) {
      String resp = "ZPUB:" + currentZpub + "\n";
      if (fromBle)
        sendBleData(resp);
      else
        Serial.print(resp);
    } else {
      if (fromBle)
        sendBleData("ERROR:NO_WALLET\n");
      else
        Serial.println("ERROR:NO_WALLET");
    }
    return;
  }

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
    if (cmd.equalsIgnoreCase("GET_EVM_ADDR")) resp = "EVM_ADDR:" + currentEvmAddress + "\n";
    else if (cmd.equalsIgnoreCase("GET_SOL_ADDR")) resp = "SOL_ADDR:" + currentSolAddress + "\n";
    else if (cmd.equalsIgnoreCase("GET_XRP_ADDR")) resp = "XRP_ADDR:" + currentXrpAddress + "\n";
    else resp = "ACCOUNTS:" + currentZpub + "|" + currentEvmAddress + "|" + currentSolAddress + "|" + currentXrpAddress + "\n";
    if (fromBle) sendBleData(resp);
    else Serial.print(resp);
    return;
  }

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
      currentState == STATE_READY_HOME || currentState == STATE_MENU_RECEIVE || currentState == STATE_SELECT_COIN || currentState == STATE_BLE_WAITING ||
      currentState == STATE_SHOW_ADDRESS || currentState == STATE_SHOW_ADDRESS_QR ||
      currentState == STATE_SHOW_ZPUB_QR || currentState == STATE_SHOW_EVM_ADDR ||
      currentState == STATE_SHOW_EVM_QR || currentState == STATE_SHOW_SOL_ADDR ||
      currentState == STATE_SHOW_SOL_QR || currentState == STATE_PROMPT_BLE ||
      currentState == STATE_PROMPT_VIEW_SEED || currentState == STATE_PROMPT_DELETE);
    if (!isSafeIdleState) {
      const char* err = (currentZpub.length() == 0) ? "ERROR:NO_WALLET\n" : "ERROR:BUSY_SIGNING\n";
      if (fromBle) sendBleData(err); else Serial.print(err);
      return;
    }
    String hexStr = cmd.substring(9); hexStr.trim();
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
      g_pendingRawTxLen = 0; g_pendingSignType = SIGN_NONE;
      if (fromBle) sendBleData("ERROR:INVALID_EVM_TX\n");
      else Serial.println("ERROR:INVALID_EVM_TX");
    }
    return;
  }

  if (cmd.equalsIgnoreCase("SOL_UNLOCK")) {
    bool isSafeIdleState = (currentZpub.length() > 0) && (
      currentState == STATE_READY_HOME ||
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

  if (cmd.startsWith("SIGN_SOL:")) {
    bool isSafeIdleState = (currentZpub.length() > 0) && (
      currentState == STATE_READY_HOME || currentState == STATE_MENU_RECEIVE || currentState == STATE_SELECT_COIN || currentState == STATE_BLE_WAITING ||
      currentState == STATE_SHOW_ADDRESS || currentState == STATE_SHOW_ADDRESS_QR ||
      currentState == STATE_SHOW_ZPUB_QR || currentState == STATE_SHOW_EVM_ADDR ||
      currentState == STATE_SHOW_EVM_QR || currentState == STATE_SHOW_SOL_ADDR ||
      currentState == STATE_SHOW_SOL_QR || currentState == STATE_PROMPT_BLE ||
      currentState == STATE_PROMPT_VIEW_SEED || currentState == STATE_PROMPT_DELETE);
    if (!isSafeIdleState) {
      const char* err = (currentZpub.length() == 0) ? "ERROR:NO_WALLET\n" : "ERROR:BUSY_SIGNING\n";
      if (fromBle) sendBleData(err); else Serial.print(err);
      return;
    }
    String hexStr = cmd.substring(9); hexStr.trim();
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
      g_pendingRawTxLen = 0; g_pendingSignType = SIGN_NONE;
      if (fromBle) sendBleData("ERROR:INVALID_SOL_TX\n");
      else Serial.println("ERROR:INVALID_SOL_TX");
    }
    return;
  }

  if (cmd.startsWith("SIGN_XRP:")) {
    bool isSafeIdleState = (currentZpub.length() > 0) && (
      currentState == STATE_READY_HOME || currentState == STATE_MENU_RECEIVE || currentState == STATE_SELECT_COIN || currentState == STATE_BLE_WAITING ||
      currentState == STATE_SHOW_ADDRESS || currentState == STATE_SHOW_ADDRESS_QR ||
      currentState == STATE_SHOW_ZPUB_QR || currentState == STATE_SHOW_EVM_ADDR ||
      currentState == STATE_SHOW_EVM_QR || currentState == STATE_SHOW_SOL_ADDR ||
      currentState == STATE_SHOW_SOL_QR || currentState == STATE_SHOW_XRP_ADDR ||
      currentState == STATE_PROMPT_BLE ||
      currentState == STATE_MENU_SETTINGS || currentState == STATE_SETTINGS_MENU ||
      currentState == STATE_PROMPT_VIEW_SEED || currentState == STATE_PROMPT_DELETE);
    if (!isSafeIdleState) {
      const char* err = (currentZpub.length() == 0) ? "ERROR:NO_WALLET\n" : "ERROR:BUSY_SIGNING\n";
      if (fromBle) sendBleData(err); else Serial.print(err);
      return;
    }
    String hexStr = cmd.substring(9); hexStr.trim();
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
      g_pendingRawTxLen = 0; g_pendingSignType = SIGN_NONE;
      if (fromBle) sendBleData("ERROR:INVALID_XRP_TX\n");
      else Serial.println("ERROR:INVALID_XRP_TX");
    }
    return;
  }

  // HARDENING DE PRIVACIDAD: derivar direcciones revela tu historial de
  // recepción. Se exige la MISMA ventana de confirmación física de 30s que
  // GET_ZPUB (g_allowedZpubUntil). (GET_ADDR y VERIFY_ADDR comparten la puerta:
  // sin botón físico, ERROR:NO_AUTH)
  if (cmd.equalsIgnoreCase("GET_ADDR") ||
      cmd.equalsIgnoreCase("CMD:GET_ADDR")) {
    if (esp_timer_get_time() > g_allowedZpubUntil) {
      if (fromBle)
        sendBleData("ERROR:NO_AUTH\n");
      else
        Serial.println("ERROR:NO_AUTH");
      return;
    }
  }

  // Verificación remota de dirección HD solicitada desde Signer/Web
  if (cmd.startsWith("VERIFY_ADDR:") || cmd.startsWith("CMD:VERIFY_ADDR:")) {
    if (esp_timer_get_time() > g_allowedZpubUntil) {
      if (fromBle)
        sendBleData("ERROR:NO_AUTH\n");
      else
        Serial.println("ERROR:NO_AUTH");
      return;
    }
    bool isSafeIdleState =
        (currentZpub.length() > 0) && (currentState == STATE_READY_HOME ||
                                       currentState == STATE_BLE_WAITING ||
                                       currentState == STATE_SHOW_ADDRESS ||
                                       currentState == STATE_SHOW_ADDRESS_QR ||
                                       currentState == STATE_SHOW_ZPUB_QR ||
                                       currentState == STATE_PROMPT_BLE ||
                                       currentState == STATE_PROMPT_VIEW_SEED ||
                                       currentState == STATE_PROMPT_DELETE);

    if (!isSafeIdleState) {
      if (currentZpub.length() == 0) {
        if (fromBle)
          sendBleData("ERROR:NO_WALLET\n");
        else
          Serial.println("ERROR:NO_WALLET");
      } else {
        if (fromBle)
          sendBleData("ERROR:BUSY_SIGNING\n");
        else
          Serial.println("ERROR:BUSY_SIGNING");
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
      if (fromBle)
        sendBleData("ERROR:INVALID_INDEX\n");
      else
        Serial.println("ERROR:INVALID_INDEX");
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

    String resp =
        "ADDR:" + String(change) + ":" + String(idx) + ":" + derivedAddr + "\n";
    if (fromBle)
      sendBleData(resp);
    else
      Serial.print(resp);
    return;
  }

  if (cmd.equalsIgnoreCase("GET_ADDR") ||
      cmd.equalsIgnoreCase("CMD:GET_ADDR")) {
    if (currentZpub.length() == 0) {
      if (fromBle)
        sendBleData("ERROR:NO_WALLET\n");
      else
        Serial.println("ERROR:NO_WALLET");
      return;
    }
    if (currentAddress.length() == 0) {
      derivePublicAddress();
    }
    String resp = "ADDR:" + String(currentAddressChange) + ":" +
                  String(currentAddressIndex) + ":" + currentAddress + "\n";
    if (fromBle)
      sendBleData(resp);
    else
      Serial.print(resp);
    return;
  }

  String b64 = "";
  if (cmd.startsWith("PSBT:")) {
    b64 = cmd.substring(5);
  } else if (cmd.startsWith("cHNidP8")) {
    b64 = cmd;
  }

  if (b64.length() > 0) {
    bool isSafeIdleState =
        (currentZpub.length() > 0) && (currentState == STATE_READY_HOME ||
                                       currentState == STATE_BLE_WAITING ||
                                       currentState == STATE_SHOW_ADDRESS ||
                                       currentState == STATE_SHOW_ADDRESS_QR ||
                                       currentState == STATE_SHOW_ZPUB_QR ||
                                       currentState == STATE_PROMPT_BLE ||
                                       currentState == STATE_PROMPT_VIEW_SEED ||
                                       currentState == STATE_PROMPT_DELETE);

    if (!isSafeIdleState) {
      if (currentZpub.length() == 0) {
        if (fromBle)
          sendBleData("ERROR:NO_WALLET\n");
        else
          Serial.println("ERROR:NO_WALLET");
      } else {
        if (fromBle)
          sendBleData("ERROR:BUSY_SIGNING\n");
        else
          Serial.println("ERROR:BUSY_SIGNING");
      }
      return;
    }
    b64.trim();
    if (parseIncomingPSBT(b64)) {
      if (fromBle)
        sendBleData("{\"status\":\"ok\",\"msg\":\"PSBT_LOADED\"}\n");
      else
        Serial.println("{\"status\":\"ok\",\"msg\":\"PSBT_LOADED\"}");
      currentState = STATE_PSBT_REVIEW;
      renderScreen();
    } else {
      if (fromBle)
        sendBleData("ERROR:INVALID_PSBT\n");
      else
        Serial.println("ERROR:INVALID_PSBT");
    }
    return;
  }
}

// ==========================================
// CONTROLADOR BLUETOOTH LOW ENERGY (BLE)
// ==========================================
class BleServerCallbacks : public BLEServerCallbacks {
  void onConnect(BLEServer *pServer) {
    bleConnected = true;
    BLEDevice::getAdvertising()->stop(); // Enlace exclusivo: se oculta a otros
    bleScreenNeedsUpdate = true;
  }
  void onDisconnect(BLEServer *pServer) {
    bleConnected = false;
    if (bleActive) {
      BLEDevice::startAdvertising();
      bleScreenNeedsUpdate = true;
    }
  }
};

class BleRxCallbacks : public BLECharacteristicCallbacks {
  void onWrite(BLECharacteristic *pCharacteristic) {
    String rxValue = pCharacteristic->getValue().c_str();
    if (rxValue.length() > 0) {
      for (size_t i = 0; i < rxValue.length(); i++) {
        char c = rxValue[i];
        if (c == '\n' || c == '\r') {
          bleRxBuffer.trim();
          if (bleRxBuffer.length() > 0) {
            if (bleMutex != NULL &&
                xSemaphoreTake(bleMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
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
  if (bleInitialized)
    return;
  Serial.println("[BLE] Inicializando stack BLE...");
  Serial.flush();

  BLEDevice::init("SIVAR-COLD-WALLET");
  esp_ble_tx_power_set(ESP_BLE_PWR_TYPE_DEFAULT, ESP_PWR_LVL_N3);
  esp_ble_tx_power_set(ESP_BLE_PWR_TYPE_ADV, ESP_PWR_LVL_N3);

  pBleServer = BLEDevice::createServer();
  pBleServer->setCallbacks(new BleServerCallbacks());

  BLEService *pService = pBleServer->createService(BLE_SERVICE_UUID);
  pBleTxChar = pService->createCharacteristic(
      BLE_CHARACTERISTIC_UUID_TX, BLECharacteristic::PROPERTY_NOTIFY);
  pBleTxChar->addDescriptor(new BLE2902());

  BLECharacteristic *pRxChar = pService->createCharacteristic(
      BLE_CHARACTERISTIC_UUID_RX,
      BLECharacteristic::PROPERTY_WRITE | BLECharacteristic::PROPERTY_WRITE_NR);
  pRxChar->setCallbacks(new BleRxCallbacks());
  pService->start();

  BLEAdvertising *pAdvertising = BLEDevice::getAdvertising();
  pAdvertising->addServiceUUID(BLE_SERVICE_UUID);
  pAdvertising->setScanResponse(true);
  pAdvertising->setMinPreferred(0x06);
  pAdvertising->setMaxPreferred(0x12);

  bleInitialized = true;
  Serial.printf("[BLE] BLE inicializado OK. Heap libre: %u bytes\n",
                ESP.getFreeHeap());
  Serial.flush();
}

void startBle() {
  if (!bleInitialized) {
    initBleStack();
  }
  if (bleActive)
    return;

  BLEDevice::startAdvertising();
  bleActive = true;
  bleConnected = false;
  bleRxBuffer = "";
  Serial.printf("[BLE] BLE Activo y Anunciando. Heap libre: %u bytes\n",
                ESP.getFreeHeap());
}

void stopBle() {
  if (!bleInitialized || !bleActive)
    return;
  bleActive = false;
  BLEDevice::getAdvertising()->stop();
  if (bleConnected && pBleServer != nullptr) {
    pBleServer->disconnect(pBleServer->getConnId());
  }
  bleConnected = false;
  Serial.println("[BLE] BLE Publicidad pausada y cliente desconectado");
}

void sendBleData(const String &str) {
  if (!bleInitialized || !pBleTxChar || !bleConnected)
    return;
  size_t len = str.length();
  size_t offset = 0;
  while (offset < len) {
    size_t chunkLen = len - offset;
    if (chunkLen > 120)
      chunkLen = 120;
    String chunk = str.substring(offset, offset + chunkLen);
    pBleTxChar->setValue((uint8_t *)chunk.c_str(), chunk.length());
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
  pinMode(BUTTON_PIN, INPUT);        // Botón ARRIBA (GPIO 35) tiene pull-up fisico en PCB
  pinMode(BUTTON_2_PIN, INPUT_PULLUP); // Botón ABAJO (GPIO 0) usa pull-up interno

  // Inicializar acumulador de jitter continuo desde el primer microsegundo de
  // arranque
  mbedtls_sha256_init(&g_jitter_ctx);
  mbedtls_sha256_starts(&g_jitter_ctx, 0);
  g_jitter_ctx_inited = true;
  feedButtonJitter();

  delay(150);

  // BLE diferido: Las radios Wi-Fi y BLE permanecen 100% apagadas durante la
  // creación de semilla para no interferir con el SAR ADC ni corromper el TRNG
  Serial.println(
      "[SETUP] Hardware inicializado. Stack BLE diferido on-demand.");
  Serial.flush();

  display.begin();

  if (esp_sleep_get_wakeup_cause() != ESP_SLEEP_WAKEUP_EXT0) {
    showToast("SIVAR COLD WALLET", "Bitcoin Hardware Signer", "SegWit BIP-84 | PBKDF2 600k", COL_BLUE);
    delay(500);
  }

  prefs.begin("bip39_sec", false);
  int failedAttempts = prefs.getInt("failed_attempts", 0);
  prefs.end();

  if (failedAttempts >= MAX_PIN_ATTEMPTS) {
    showToast("BLOQUEO SEGURIDAD", "Limite de intentos", "Borrando flash...", COL_RED);
    delay(2000);
    clearWalletFromNVS();
    currentState = STATE_NO_WALLET;
    renderScreen();
    lastActivityMs = millis();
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
      for (int i = 0; i < 6; i++)
        pinDigits[i] = 0;
      currentState = STATE_INPUT_PIN_FOR_SEED;
    } else {
      currentState = STATE_READY_HOME;
    }
  } else {
    currentState = STATE_NO_WALLET;
  }
  renderScreen();
  flushButton();
  lastActivityMs = millis();
}

// ==========================================
// MODO SUSPENSION / DEEP SLEEP (LILYGO T-DISPLAY)
// ==========================================
void enterDeepSleep() {
  showToast("MODO SUSPENSION", "Ahorro de energia", "Pulsa ARRIBA para encender", COL_BLUE);
  delay(1000);
  unsigned long t0 = millis();
  while ((digitalRead(BUTTON_PIN) == LOW || digitalRead(BUTTON_2_PIN) == LOW) &&
         (millis() - t0 < 3000)) {
    delay(20);
  }
  clearSecretsRAM();
  if (bleActive) {
    stopBle();
  }
  display.sleepDisplay();
  esp_sleep_enable_ext0_wakeup(GPIO_NUM_35, 0);
  esp_deep_sleep_start();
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

  // Refresco honesto del estado AUTH en pantalla BLE: al expirar la ventana de
  // 30 s (sin eventos BLE que redibujen), retirar el "ACTIVA" para no enganar
  // al usuario.
  {
    static bool lastAuthActive = false;
    bool authActive = (currentState == STATE_BLE_WAITING) &&
                      (esp_timer_get_time() < g_allowedZpubUntil);
    if (authActive != lastAuthActive) {
      lastAuthActive = authActive;
      if (currentState == STATE_BLE_WAITING)
        renderScreen();
    }
  }

  String bleCmd = "";
  if (bleMutex != NULL &&
      xSemaphoreTake(bleMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
    if (pendingBleCommand) {
      bleCmd = incomingBleCommand;
      incomingBleCommand = "";
      pendingBleCommand = false;
    }
    xSemaphoreGive(bleMutex);
  }

  if (bleCmd.length() > 0) {
    lastActivityMs = millis();
    handleIncomingCommand(bleCmd, true);
  }

  while (Serial.available()) {
    lastActivityMs = millis();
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
    lastActivityMs = millis();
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
      if (millis() >= ignoreBtn1Until && duration > 30 &&
          duration < LONG_PRESS_MS) {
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
    lastActivityMs = millis();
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
      if (millis() >= ignoreBtn2Until && duration2 > 30 &&
          duration2 < LONG_PRESS_MS) {
        handleButton2ShortPress();
        renderScreen();
      }
    }
  }

  // Refresco periódico del indicador de batería en pantallas de menú (detecta USB/carga en vivo)
  if (currentState == STATE_READY_HOME || currentState == STATE_NO_WALLET ||
      currentState == STATE_MENU_RECEIVE || currentState == STATE_MENU_SETTINGS ||
      currentState == STATE_SETTINGS_MENU || currentState == STATE_BLE_WAITING) {
    static unsigned long lastBatUiMs = 0;
    if (millis() - lastBatUiMs >= 2000) {
      lastBatUiMs = millis();
      bool prevChg = g_batCharging;
      uint8_t prevBars = g_batBars;
      float prevVolt = g_batVoltage;
      updateBatteryReading(true);
      bool voltChanged = (currentState == STATE_MENU_SETTINGS) && (fabsf(g_batVoltage - prevVolt) >= 0.02f);
      if (g_batCharging != prevChg || g_batBars != prevBars || voltChanged) {
        renderScreen();
      }
    }
  }

  // Auto-suspensión tras 2 minutos de inactividad (si no hay sesión BLE conectada)
  if (!bleConnected && (millis() - lastActivityMs >= AUTO_SLEEP_MS)) {
    enterDeepSleep();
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
    currentState = STATE_SHOW_ADDRESS;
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
    if (millis() - bleEnteredAt < 500)
      break;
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
    if (bleActive) sendBleData("ERROR:USER_CANCELLED\n");
    else Serial.println("ERROR:USER_CANCELLED");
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
      showToast("CREANDO SEMILLA", "Cosechando entropia TRNG...", nullptr, COL_BLUE);

      uint8_t entropy[16];
      bool ok = generateSecureEntropy(entropy, sizeof(entropy), nullptr);
      if (ok) {
        const char *m = generateMnemonic(12, entropy, sizeof(entropy));
        setupMnemonicWordsFromGenerated(m);
        secureZero(entropy, sizeof(entropy));
        flushButton();
        mnemonicPage = 0;
        currentState = STATE_SHOW_INITIAL_MNEMONIC;
      } else {
        secureZero(entropy, sizeof(entropy));
        showToast("ERROR ENTROPIA", "Fallo test NIST", "Intenta de nuevo", COL_RED);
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
        showToast("CONDENSANDO DADOS", "Whitening SHA-256...", nullptr, COL_BLUE);

        uint8_t entropy[16];
        bool ok = generateSecureEntropy(entropy, sizeof(entropy), g_diceRolls);
        secureZero(g_diceRolls, sizeof(g_diceRolls));
        g_diceRollCount = 0;

        if (ok) {
          const char *m = generateMnemonic(12, entropy, sizeof(entropy));
          setupMnemonicWordsFromGenerated(m);
          secureZero(entropy, sizeof(entropy));

          flushButton();
          mnemonicPage = 0;
          currentState = STATE_SHOW_INITIAL_MNEMONIC;
        } else {
          showToast("ERROR ENTROPIA", "Intenta de nuevo", nullptr, COL_RED);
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
        // Si el contador está en 0 y mantiene pulsado [ < ], cancela y vuelve
        // al menú inicial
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
      strncpy(g_mnemonicWords[g_importWordIdx], g_importCandidate,
              sizeof(g_mnemonicWords[0]) - 1);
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
          if (i < 11)
            strcat(g_mnemonic, " ");
        }

        if (checkMnemonic(g_mnemonic)) {
          showToast("SEMILLA CORRECTA", "Checksum BIP-39 OK", nullptr, COL_GREEN);
          delay(1500);

          currentState = STATE_NOTICE_PASSPHRASE;
        } else {
          showToast("CHECKSUM INVALIDO", "Las palabras no cuadran", "Revisa e intenta de nuevo", COL_RED);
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
        // No se verifica contra ningún hash en NVS para no dejar pistas a un
        // atacante con volcado de Flash. Se deriva directamente en RAM; si es
        // errónea, fallará naturalmente con 0 firmas válidas.
        strncpy(g_passphrase, g_inputBuffer, sizeof(g_passphrase) - 1);
        g_passphrase[sizeof(g_passphrase) - 1] = '\0';
        secureZero(g_inputBuffer, sizeof(g_inputBuffer));
        g_inputBufferLen = 0;
        isSigningPassphrase = false;

        if (pendingUnlockReturnState != STATE_READY_HOME) {
          WalletState ret = pendingUnlockReturnState;
          pendingUnlockReturnState = STATE_READY_HOME;
          showToast("DERIVANDO LLAVES", "Actualizando cuenta...", nullptr, COL_BLUE);
          deriveWalletKeys();
          clearSecretsRAM();
          currentState = ret;
          flushButton();
          renderScreen();
          return;
        }

        showToast("DERIVANDO LLAVES", "Firmando PSBT...", nullptr, COL_BLUE);

        executePSBTSigning();
        return;
      }

      // Exigir mínimo 8 caracteres para asegurar alta entropía física de la
      // palabra 25
      if (g_inputBufferLen < 8) {
        showToast("PASSPHRASE CORTA", "Minimo 8 caracteres!", nullptr, COL_RED);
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
      for (int i = 0; i < 6; i++)
        pinDigits[i] = 0;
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

      showToast("GUARDANDO WALLET", "Cifrando con PIN...", "PBKDF2 600k + AES-256", COL_BLUE);

      deriveWalletKeys();
      saveWalletToNVS(pinBuf);
      secureZero(pinBuf, sizeof(pinBuf));
      clearSecretsRAM(); // Hardening: Destruye inmediatamente g_mnemonic y
                         // g_passphrase de la memoria RAM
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
      for (int i = 0; i < 6; i++)
        pinDigits[i] = 0;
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
      showToast("ZPUB QR", "Generando codigo QR...", nullptr, COL_BLUE);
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
      for (int i = 0; i < 6; i++)
        pinDigits[i] = 0;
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
    // Si ya tiene direccion, nunca autorizar ZPUB desde pantallas individuales
    break;
  }

  case STATE_SHOW_EVM_QR:
  case STATE_SHOW_SOL_QR:
  case STATE_SHOW_XRP_QR:
    // No autorizar ZPUB desde pantallas de direcciones individuales
    break;

  case STATE_SHOW_ZPUB_QR:
    if (currentZpub.length() == 0) {
      wantsToViewSeed = false;
      currentPinIndex = 0;
      for (int i = 0; i < 6; i++)
        pinDigits[i] = 0;
      currentState = STATE_INPUT_PIN_FOR_SEED;
    } else {
      // Hardening: Autorización física temporal para exportar ZPUB (solo en ZPUB QR y BLE)
      g_allowedZpubUntil = esp_timer_get_time() + 30000000ULL;
      showToast("EXPORTAR ZPUB", "AUTORIZADO (30s)", "Listo en PC / Signer", COL_GREEN);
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
    // mataba la sesion (stopBle), y la ventana de exportacion
    // (GET_ZPUB/GET_ADDR/ VERIFY_ADDR) solo se podia abrir en el menu ANTES de
    // conectar. Emparejar Web Bluetooth tarda mas de 30 s => exportar/auditar
    // por BLE era imposible (catch-22). NUEVO FLUJO: mantener presionado con la
    // sesion viva abre la ventana de 30 s SIN cortar BLE (renovable:
    // re-mantener reinicia los 30 s). El click corto del boton 1 sigue siendo
    // "salir" y el boton 2 no autoriza. La propiedad de seguridad NO cambia:
    // presencia fisica deliberada + ventana corta.
    if (millis() - bleEnteredAt < 500)
      break; // ignorar rebote de entrada
    g_allowedZpubUntil = esp_timer_get_time() + 30000000ULL;
    showToast("AUTH EXPORT 30s", bleConnected ? "BLE CONECTADO" : "BLE anunciando", "Usa el Signer ahora", COL_GREEN);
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
      showToast(tr("IDIOMA", "LANGUAGE"), tr("Espanol activado", "English enabled"), nullptr, COL_GREEN);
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
    for (int i = 0; i < 6; i++)
      pinDigits[i] = 0;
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
      for (int i = 0; i < 6; i++)
        pinDigits[i] = 0;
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
    for (int i = 0; i < 6; i++)
      pinDigits[i] = 0;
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

      showToast("VERIFICANDO PIN", "Calculando PBKDF2...", nullptr, COL_BLUE);

      bool authSuccess = verifyPinAndDecrypt(pinBuf);
      secureZero(pinBuf, sizeof(pinBuf));
      flushButton();

      if (authSuccess) {
        if (wantsToDeleteWallet) {
          wantsToDeleteWallet = false;
          showToast("BORRANDO WALLET", "Memoria formateada", nullptr, COL_RED);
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

          // Si la wallet usa Passphrase y aún no está en RAM en esta sesión,
          // pedirla
          if (hasPass && strlen(g_passphrase) == 0) {
            isSigningPassphrase = true;
            secureZero(g_inputBuffer, sizeof(g_inputBuffer));
            g_inputBufferLen = 0;
            charIndex = 0;
            currentState = STATE_INPUT_PASSPHRASE;
            showToast("PASSPHRASE BIP-39", "Ingresa tu frase secreta", nullptr, COL_BLUE);
            delay(1200);
            flushButton();
            renderScreen();
            return;
          }

          isSigningPSBT = false;
          executePSBTSigning();
          return;
        }

        showToast("PIN CORRECTO!", "Claves listas OK", nullptr, COL_GREEN);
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
            showToast("PASSPHRASE BIP-39", "Ingresa tu frase secreta", nullptr, COL_BLUE);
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

        char failBuf[32];
        snprintf(failBuf, sizeof(failBuf), "Fallos: %d / %d", attempts, MAX_PIN_ATTEMPTS);
        showToast("PIN INCORRECTO!", failBuf, nullptr, COL_RED);
        delay(1500);
        flushButton();

        if (attempts >= MAX_PIN_ATTEMPTS) {
          showToast("BLOQUEO SEGURIDAD", "Limite de intentos", "Borrando flash...", COL_RED);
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
    noWalletMenuOption =
        (noWalletMenuOption + 2) % 3; // Retroceder opción (3 - 1 = +2)
    break;

  case STATE_DICE_ENTROPY:
    g_diceOptionIndex =
        (g_diceOptionIndex + 6) % 7; // Retroceder cara (7 - 1 = +6)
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
    if (millis() - bleEnteredAt < 500)
      break;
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
    if (bleActive) sendBleData("ERROR:USER_CANCELLED\n");
    else Serial.println("ERROR:USER_CANCELLED");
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
  case STATE_READY_HOME:
  case STATE_NO_WALLET:
    enterDeepSleep();
    break;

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
// RENDERIZADOR DE PANTALLA (NATIVO 240x135 IPS - AZUL SIVAR EXCHANGE #0052FF)
// ==========================================
void renderScreen() {
  display.clearDisplay();
  display.setFont(NULL);
  display.setTextColor(COL_WHITE);
  display.setTextSize(1);

  switch (currentState) {
    case STATE_NO_WALLET: {
      drawFrameAndHeader("SIVAR COLD", COL_BLUE);
      const char* opts[3] = { "Crear Billetera", "Crear con Dados", "Importar Semilla" };
      for (int i = 0; i < 3; i++) {
        int boxY = 33 + i * 25;
        int baseY = boxY + 16;
        if (noWalletMenuOption == i) {
          display.fillRoundRect(10, boxY, 220, 22, 6, COL_BLUE_DARK);
          display.drawRoundRect(10, boxY, 220, 22, 6, COL_BLUE);
          display.fillCircle(22, boxY + 11, 3, COL_ACCENT);
          drawFontLeft(&FreeSansBold9pt7b, opts[i], 34, baseY, COL_WHITE);
        } else {
          display.fillRoundRect(10, boxY, 220, 22, 6, COL_CARD);
          display.drawRoundRect(10, boxY, 220, 22, 6, COL_BORDER);
          drawFontLeft(&FreeSans9pt7b, opts[i], 34, baseY, COL_GRAY);
        }
      }
      drawDualFooter("Arr: Mover/OK", COL_BLUE_DARK, COL_ACCENT, "Mant Abj: Dormir", COL_BORDER, COL_GRAY);
      break;
    }

    case STATE_DICE_ENTROPY: {
      char hdr[24];
      snprintf(hdr, sizeof(hdr), "DADOS D6 (%02d/%d)", g_diceRollCount, DICE_ROLLS_REQUIRED);
      drawFrameAndHeader(hdr, COL_BLUE);
      char histBuf[36] = "Hist: ";
      if (g_diceRollCount == 0) {
        strcat(histBuf, "(vacio)");
      } else {
        int startShow = (g_diceRollCount > 11) ? (g_diceRollCount - 11) : 0;
        int pos = strlen(histBuf);
        for (int i = startShow; i < g_diceRollCount && pos < 33; i++) {
          histBuf[pos++] = g_diceRolls[i];
          histBuf[pos++] = ' ';
        }
        histBuf[pos] = '\0';
      }
      drawFontLeft(&FreeSans9pt7b, histBuf, 14, 52, COL_GRAY);
      display.drawRoundRect(24, 64, 192, 38, 6, (g_diceOptionIndex < 6) ? COL_ACCENT : COL_RED);
      if (g_diceOptionIndex < 6) {
        char valBuf[24];
        snprintf(valBuf, sizeof(valBuf), "< VALOR: %d >", g_diceOptionIndex + 1);
        drawFontCentered(&FreeSansBold12pt7b, valBuf, 83, COL_WHITE);
      } else {
        drawFontCentered(&FreeSansBold12pt7b, "< BORRAR >", 83, COL_RED);
      }
      drawFooterHint("Arr: Rotar / Mant: OK | Abj: Deshacer", COL_BLUE);
      break;
    }

    case STATE_IMPORT_MNEMONIC: {
      char hdr[24];
      snprintf(hdr, sizeof(hdr), "PALABRA [ %d/12 ]", g_importWordIdx + 1);
      drawFrameAndHeader(hdr, COL_BLUE);
      char prefBuf[32];
      snprintf(prefBuf, sizeof(prefBuf), "Prefijo: %s_", g_importPrefix);
      drawFontLeft(&FreeSans9pt7b, prefBuf, 14, 48, COL_WHITE);
      char candBuf[36];
      if (g_candidateCount == 1 || g_exactMatchFound) {
        snprintf(candBuf, sizeof(candBuf), "-> %s", g_importCandidate);
        drawFontLeft(&FreeSansBold9pt7b, candBuf, 14, 65, COL_GREEN);
      } else if (g_candidateCount > 1) {
        snprintf(candBuf, sizeof(candBuf), "-> %d posibles", g_candidateCount);
        drawFontLeft(&FreeSans9pt7b, candBuf, 14, 65, COL_GRAY);
      } else {
        drawFontLeft(&FreeSans9pt7b, "-> Sin coincidencias", 14, 65, COL_RED);
      }
      int numL = strlen(g_nextLetters);
      bool hasOkAction = (g_candidateCount == 1 || g_exactMatchFound);
      uint8_t boxCol = COL_ACCENT;
      if (g_importCharIndex == numL) boxCol = COL_RED;
      else if (hasOkAction && g_importCharIndex == numL + 1) boxCol = COL_GREEN;
      display.drawRoundRect(18, 72, 204, 32, 6, boxCol);
      char selBuf[32];
      if (g_importCharIndex < numL) {
        snprintf(selBuf, sizeof(selBuf), "Letra:  [ %c ]", g_nextLetters[g_importCharIndex]);
        drawFontCentered(&FreeSansBold12pt7b, selBuf, 88, COL_WHITE);
      } else if (g_importCharIndex == numL) {
        drawFontCentered(&FreeSansBold9pt7b, g_importPrefixLen > 0 ? "[ BORRAR ]" : "[ CANCELAR ]", 88, COL_RED);
      } else if (hasOkAction && g_importCharIndex == numL + 1) {
        snprintf(selBuf, sizeof(selBuf), "OK: %s", g_importCandidate);
        drawFontCentered(&FreeSansBold9pt7b, selBuf, 88, COL_GREEN);
      }
      drawFooterHint("Arr: Mover / Mant: OK | Abj: Borrar", COL_BLUE);
      break;
    }

    case STATE_SHOW_INITIAL_MNEMONIC:
    case STATE_VIEW_SEED_AUTHORIZED: {
      char hdr[24];
      if (mnemonicPage < 3) snprintf(hdr, sizeof(hdr), "SEMILLA (%d/3)", mnemonicPage + 1);
      else snprintf(hdr, sizeof(hdr), "RESPALDO PAPEL");
      drawFrameAndHeader(hdr, COL_BLUE);
      if (mnemonicPage < 3) {
        int base = mnemonicPage * 4;
        for (int i = 0; i < 4; i++) {
          int x = (i / 2 == 0) ? 14 : 124;
          int baseY = 58 + (i % 2) * 32;
          char numBuf[8];
          snprintf(numBuf, sizeof(numBuf), "%d.", base + i + 1);
          drawFontLeft(&FreeSansBold9pt7b, numBuf, x, baseY, COL_ACCENT);
          drawFontLeft(&FreeSans9pt7b, g_mnemonicWords[base + i], x + 26, baseY, COL_WHITE);
        }
        drawFooterHint("Arr: Siguiente / Mant: Avanzar", COL_BLUE);
      } else {
        drawFontCentered(&FreeSans9pt7b, "Anotaste las 12 palabras", 52, COL_WHITE);
        drawFontCentered(&FreeSans9pt7b, "en papel de forma segura?", 72, COL_GRAY);
        drawFontCentered(&FreeSansBold9pt7b, "Manten ARRIBA para seguir", 96, COL_ACCENT);
        drawFooterHint("Abj: Revisar palabras", COL_BLUE);
      }
      break;
    }

    case STATE_NOTICE_PASSPHRASE:
      drawFrameAndHeader("PASSPHRASE BIP-39", COL_BLUE);
      drawFontCentered(&FreeSansBold9pt7b, "Palabra 25 Requerida", 48, COL_ACCENT);
      drawFontCentered(&FreeSans9pt7b, "Protege fondos aun si", 72, COL_WHITE);
      drawFontCentered(&FreeSans9pt7b, "extraen el chip fisico.", 92, COL_GRAY);
      drawFooterHint("Mant ARRIBA: Escribir", COL_BLUE);
      break;

    case STATE_INPUT_PASSPHRASE: {
      drawFrameAndHeader("PALABRA 25 BIP-39", COL_BLUE);
      if (g_inputBufferLen == 0) {
        drawFontCentered(&FreeSans9pt7b, "[ Escribe tu frase ]", 48, COL_GRAY);
      } else if (g_inputBufferLen <= 22) {
        drawFontCentered(&FreeSans9pt7b, g_inputBuffer, 48, COL_WHITE);
      } else {
        char tailBuf[26];
        snprintf(tailBuf, sizeof(tailBuf), "..%s", g_inputBuffer + (g_inputBufferLen - 20));
        drawFontCentered(&FreeSans9pt7b, tailBuf, 48, COL_WHITE);
      }
      uint8_t boxCol = (charIndex > charsetLen + 1) ? COL_GREEN : ((charIndex == charsetLen + 1) ? COL_RED : COL_ACCENT);
      display.drawRoundRect(20, 64, 200, 38, 6, boxCol);
      if (charIndex < charsetLen) {
        char cBuf[16];
        snprintf(cBuf, sizeof(cBuf), "[   %c   ]", charset[charIndex]);
        drawFontCentered(&FreeSansBold12pt7b, cBuf, 83, COL_WHITE);
      } else if (charIndex == charsetLen) {
        drawFontCentered(&FreeSansBold9pt7b, "[ ESPACIO ]", 83, COL_ACCENT);
      } else if (charIndex == charsetLen + 1) {
        drawFontCentered(&FreeSansBold9pt7b, "[ BORRAR ]", 83, COL_RED);
      } else {
        drawFontCentered(&FreeSansBold12pt7b, "[  OK  ]", 83, COL_GREEN);
      }
      drawFooterHint("Arr: Letra / Mant: OK | Abj: Atras", COL_BLUE);
      break;
    }

    case STATE_SET_PIN:
    case STATE_INPUT_PIN_FOR_SEED: {
      const char* hdr = tr("INGRESAR PIN", "ENTER PIN");
      uint8_t accent = COL_BLUE;
      if (currentState == STATE_SET_PIN) hdr = tr("CREAR PIN (6 DIG)", "SET PIN (6 DIG)");
      else if (g_pendingSignType == SIGN_SOL_UNLOCK) { hdr = tr("DESBLOQUEAR SOL", "UNLOCK SOLANA"); accent = COL_ACCENT; }
      else if (isSigningPSBT) { hdr = tr("FIRMAR CON PIN", "SIGN WITH PIN"); accent = COL_GREEN; }
      else if (wantsToDeleteWallet) { hdr = tr("BORRAR WALLET", "WIPE WALLET"); accent = COL_RED; }
      drawFrameAndHeader(hdr, accent);
      uint8_t selBg = (accent == COL_GREEN) ? COL_GREEN_DARK : ((accent == COL_RED) ? COL_RED_DARK : COL_BLUE_DARK);
      for (int i = 0; i < 6; i++) {
        int x = 14 + (i * 36);
        int y = 46;
        if (i == currentPinIndex) {
          display.fillRoundRect(x, y, 31, 46, 6, selBg);
          display.drawRoundRect(x, y, 31, 46, 6, accent);
          display.drawRoundRect(x + 1, y + 1, 29, 44, 5, accent);
          // Pequeño indicador arriba del dígito activo
          display.fillTriangle(x + 15, y - 8, x + 11, y - 3, x + 19, y - 3, accent);
        } else {
          display.fillRoundRect(x, y, 31, 46, 6, COL_CARD);
          display.drawRoundRect(x, y, 31, 46, 6, COL_BORDER);
        }
        char dStr[2] = { (char)('0' + pinDigits[i]), '\0' };
        display.setFont(&FreeSansBold12pt7b);
        display.setTextSize(1);
        display.setTextColor(i == currentPinIndex ? COL_WHITE : (i < currentPinIndex ? COL_ACCENT : COL_GRAY));
        display.setCursor(x + 8, y + 31);
        display.print(dStr);
      }
      drawDualFooter(tr("Arr:+1 / Mant:OK", "Up:+1 / Hold:OK"), selBg, COL_WHITE, tr("Abj: Atras", "Dn: Back"), COL_BORDER, COL_GRAY);
      break;
    }

    case STATE_READY_HOME: {
      drawFrameAndHeader("SIVAR COLD", COL_BLUE);
      // Tarjeta central moderna
      display.fillRoundRect(8, 33, 224, 73, 10, COL_CARD);
      display.drawRoundRect(8, 33, 224, 73, 10, COL_BORDER);
      drawIconShield(36, 69, COL_BLUE);
      drawFontLeft(&FreeSansBold9pt7b, tr("Billetera Lista", "Wallet Ready"), 64, 54, COL_WHITE);
      drawBadgePill(64, 61, tr("ACTIVA", "ACTIVE"), COL_GREEN_DARK, COL_GREEN, COL_GREEN);
      drawBadgePill(116, 61, g_hasPassphrase ? tr("25 PALABRAS", "25 WORDS") : tr("12 PALABRAS", "12 WORDS"), COL_BLUE_DARK, COL_ACCENT);
      display.setFont(NULL);
      display.setTextSize(1);
      display.setTextColor(COL_GRAY);
      display.setCursor(64, 86);
      display.print("BTC | EVM | SOL | XRP");
      drawDualFooter(tr("Arr: Menu", "Up: Menu"), COL_BLUE, COL_WHITE, tr("Mant Abj: Dormir", "Hold Dn: Sleep"), COL_BORDER, COL_GRAY);
      break;
    }

    case STATE_MENU_RECEIVE:
      drawFrameAndHeader(tr("RECIBIR / QR", "RECEIVE / QR"), COL_BLUE);
      display.fillRoundRect(8, 33, 224, 73, 10, COL_CARD);
      display.drawRoundRect(8, 33, 224, 73, 10, COL_BORDER);
      drawIconQr(38, 69, COL_ACCENT);
      drawFontLeft(&FreeSansBold9pt7b, tr("Direcciones", "Addresses"), 68, 56, COL_WHITE);
      display.setFont(NULL); display.setTextSize(1); display.setTextColor(COL_GRAY);
      display.setCursor(68, 66); display.print("BTC, EVM, SOL, XRP, ZPUB");
      drawBadgePill(68, 80, tr("Mant Arr: Elegir", "Hold Up: Open"), COL_BLUE_DARK, COL_ACCENT);
      drawDualFooter(tr("Arr: Siguiente", "Up: Next"), COL_BORDER, COL_WHITE, tr("Abj: Atras", "Dn: Back"), COL_BORDER, COL_GRAY);
      break;

    case STATE_SELECT_COIN: {
      drawFrameAndHeader(tr("ELEGIR ACTIVO", "SELECT ASSET"), COL_BLUE);
      const char* coins[6] = {
        "Bitcoin (BTC)",
        "EVM (ETH/Base/Pol)",
        "Solana (SOL/USDC)",
        "XRP (XRPL/RLUSD)",
        tr("Exportar ZPUB (QR)", "Export ZPUB (QR)"),
        tr("< Volver al Inicio", "< Back to Home")
      };
      // Ventana deslizante de 3 opciones visibles para que respire bien
      int startIdx = receiveCoinOption - 1;
      if (startIdx < 0) startIdx = 0;
      if (startIdx > 3) startIdx = 3;
      for (int row = 0; row < 3; row++) {
        int idx = startIdx + row;
        int boxY = 33 + row * 25;
        int baseY = boxY + 16;
        if (receiveCoinOption == idx) {
          display.fillRoundRect(10, boxY, 220, 22, 6, COL_BLUE_DARK);
          display.drawRoundRect(10, boxY, 220, 22, 6, COL_BLUE);
          display.fillCircle(22, boxY + 11, 3, COL_ACCENT);
          drawFontLeft(&FreeSansBold9pt7b, coins[idx], 34, baseY, COL_WHITE);
        } else {
          display.fillRoundRect(10, boxY, 220, 22, 6, COL_CARD);
          display.drawRoundRect(10, boxY, 220, 22, 6, COL_BORDER);
          drawFontLeft(&FreeSans9pt7b, coins[idx], 34, baseY, COL_GRAY);
        }
      }
      drawDualFooter(tr("Mant Arr: Abrir", "Hold Up: Open"), COL_BLUE, COL_WHITE, tr("Arr/Abj: Mover", "Up/Dn: Move"), COL_BORDER, COL_GRAY);
      break;
    }

    case STATE_SHOW_ADDRESS: {
      char hdr[24];
      if (currentAddressChange == 1) snprintf(hdr, sizeof(hdr), "CAMBIO #%d", currentAddressIndex);
      else snprintf(hdr, sizeof(hdr), "RECIBIR #%d", currentAddressIndex);
      drawFrameAndHeader(hdr, COL_BLUE);
      if (currentAddress.length() > 0) {
        String l1 = currentAddress.substring(0, 21);
        String l2 = currentAddress.substring(21);
        drawFontCentered(&FreeSans9pt7b, l1.c_str(), 52, COL_WHITE);
        drawFontCentered(&FreeSans9pt7b, l2.c_str(), 74, COL_WHITE);
        drawCenteredText("Abj: #+1 / Mant Abj: #-1", 95, 1, COL_ACCENT);
      } else {
        drawFontCentered(&FreeSans9pt7b, "Desbloquea con PIN para", 56, COL_WHITE);
        drawFontCentered(&FreeSans9pt7b, "ver tu direccion BTC.", 80, COL_GRAY);
      }
      drawFooterHint("Arr: Ver QR", COL_BLUE);
      break;
    }

    case STATE_SHOW_ADDRESS_QR: {
      String idxStr = "#" + String(currentAddressIndex);
      const char* tag = (currentAddressChange == 1) ? "CHG" : "ADDR";
      drawCenteredQRCode(currentAddress.c_str(), tag, idxStr.c_str());
      break;
    }

    case STATE_SHOW_ZPUB_QR:
      drawCenteredQRCode(currentZpub.c_str(), "ZPUB", (esp_timer_get_time() < g_allowedZpubUntil) ? "AUTH" : "SYNC");
      break;

    case STATE_SHOW_EVM_ADDR:
      drawFrameAndHeader("EVM (0x..)", COL_BLUE);
      if (currentEvmAddress.length() > 0) {
        drawFontCentered(&FreeSans9pt7b, currentEvmAddress.substring(0, 21).c_str(), 50, COL_WHITE);
        drawFontCentered(&FreeSans9pt7b, currentEvmAddress.substring(21).c_str(), 72, COL_WHITE);
        drawCenteredText("ETH / ARB / POL / BASE / OP / BSC", 94, 1, COL_ACCENT);
        drawFooterHint("Arr: Ver QR | Abj: Atras", COL_BLUE);
      } else {
        drawFontCentered(&FreeSans9pt7b, "Desbloquea con PIN para", 56, COL_WHITE);
        drawFontCentered(&FreeSans9pt7b, "ver tu direccion EVM.", 80, COL_GRAY);
        drawFooterHint("Mant Arr: Ingresar PIN | Abj: Atras", COL_BLUE);
      }
      break;

    case STATE_SHOW_EVM_QR:
      drawCenteredQRCode(currentEvmAddress.c_str(), "EVM", "0x..");
      break;

    case STATE_SHOW_SOL_ADDR:
      drawFrameAndHeader("SOLANA (SPL)", COL_BLUE);
      if (currentSolAddress.length() > 0) {
        drawFontCentered(&FreeSans9pt7b, currentSolAddress.substring(0, 22).c_str(), 50, COL_WHITE);
        if (currentSolAddress.length() > 22) {
          drawFontCentered(&FreeSans9pt7b, currentSolAddress.substring(22).c_str(), 72, COL_WHITE);
        }
        drawCenteredText("SOL / USDC / USDT (SPL)", 94, 1, COL_ACCENT);
        drawFooterHint("Arr: Ver QR | Abj: Atras", COL_BLUE);
      } else {
        drawFontCentered(&FreeSans9pt7b, "Desbloquea con PIN para", 56, COL_WHITE);
        drawFontCentered(&FreeSans9pt7b, "ver tu direccion SOL.", 80, COL_GRAY);
        drawFooterHint("Mant Arr: Ingresar PIN | Abj: Atras", COL_BLUE);
      }
      break;

    case STATE_SHOW_SOL_QR:
      drawCenteredQRCode(currentSolAddress.c_str(), "SOL", "SPL");
      break;

    case STATE_SHOW_XRP_ADDR:
      drawFrameAndHeader("XRP LEDGER (r..)", COL_BLUE);
      if (currentXrpAddress.length() > 0) {
        drawFontCentered(&FreeSans9pt7b, currentXrpAddress.substring(0, 18).c_str(), 50, COL_WHITE);
        if (currentXrpAddress.length() > 18) {
          drawFontCentered(&FreeSans9pt7b, currentXrpAddress.substring(18).c_str(), 72, COL_WHITE);
        }
        drawCenteredText("XRP / RLUSD (XRPL)", 94, 1, COL_ACCENT);
        drawFooterHint("Arr: Ver QR | Abj: Atras", COL_BLUE);
      } else {
        drawFontCentered(&FreeSans9pt7b, "Desbloquea con PIN para", 56, COL_WHITE);
        drawFontCentered(&FreeSans9pt7b, "activar XRP / RLUSD.", 80, COL_GRAY);
        drawFooterHint("Mant Arr: Ingresar PIN | Abj: Atras", COL_BLUE);
      }
      break;

    case STATE_SHOW_XRP_QR:
      drawCenteredQRCode(currentXrpAddress.c_str(), "XRP", "XRPL");
      break;

    case STATE_PROMPT_BLE:
      drawFrameAndHeader(tr("CONECTAR APP", "CONNECT APP"), COL_BLUE);
      display.fillRoundRect(8, 33, 224, 73, 10, COL_CARD);
      display.drawRoundRect(8, 33, 224, 73, 10, COL_BORDER);
      drawIconBluetooth(38, 69, COL_ACCENT);
      drawFontLeft(&FreeSansBold9pt7b, "Bluetooth BLE", 68, 56, COL_WHITE);
      display.setFont(NULL); display.setTextSize(1); display.setTextColor(COL_GRAY);
      display.setCursor(68, 66); display.print(tr("Firmar o sincronizar", "Sign or sync wallet"));
      drawBadgePill(68, 80, tr("Mant Arr: Activar", "Hold Up: Enable"), COL_BLUE_DARK, COL_ACCENT);
      drawDualFooter(tr("Arr: Siguiente", "Up: Next"), COL_BORDER, COL_WHITE, tr("Abj: Atras", "Dn: Back"), COL_BORDER, COL_GRAY);
      break;

    case STATE_BLE_WAITING: {
      bool authActive = (esp_timer_get_time() < g_allowedZpubUntil);
      uint8_t accent = bleConnected ? COL_GREEN : COL_BLUE;
      drawFrameAndHeader("BLUETOOTH BLE", accent);
      display.fillRoundRect(8, 33, 224, 73, 10, COL_CARD);
      display.drawRoundRect(8, 33, 224, 73, 10, bleConnected ? COL_GREEN : COL_BORDER);
      drawIconBluetooth(36, 69, bleConnected ? COL_GREEN : COL_ACCENT);
      drawFontLeft(&FreeSansBold9pt7b, "SIVAR-COLD", 64, 54, COL_WHITE);
      drawBadgePill(64, 61, bleConnected ? tr("CONECTADO", "CONNECTED") : tr("ESPERANDO...", "WAITING..."), bleConnected ? COL_GREEN_DARK : COL_BLUE_DARK, bleConnected ? COL_GREEN : COL_ACCENT);
      drawBadgePill(64, 81, authActive ? "AUTH EXPORT 30s" : tr("Mant Arr: Exportar", "Hold Up: Export"), authActive ? COL_GREEN_DARK : COL_BORDER, authActive ? COL_GREEN : COL_GRAY);
      drawDualFooter("Mant: AUTH 30s", COL_BLUE_DARK, COL_ACCENT, tr("Arr/Abj: Salir", "Up/Dn: Exit"), COL_BORDER, COL_GRAY);
      break;
    }

    case STATE_MENU_SETTINGS:
      drawFrameAndHeader(tr("AJUSTES v" SIVAR_FW_VERSION, "SETTINGS v" SIVAR_FW_VERSION), COL_BLUE);
      display.fillRoundRect(8, 33, 224, 73, 10, COL_CARD);
      display.drawRoundRect(8, 33, 224, 73, 10, COL_BORDER);
      drawIconKey(38, 69, COL_ACCENT);
      drawFontLeft(&FreeSansBold9pt7b, tr("Configuracion", "Configuration"), 68, 54, COL_WHITE);
      display.setFont(NULL); display.setTextSize(1); display.setTextColor(COL_GRAY);
      {
        char batBuf[28];
        if (g_batCharging) {
          snprintf(batBuf, sizeof(batBuf), "USB: %.2fV (CHG)", g_batVoltage);
        } else {
          int pct = (int)((g_batVoltage - 3.40f) * 100.0f / (4.18f - 3.40f) + 0.5f);
          if (pct < 0) pct = 0;
          if (pct > 100) pct = 100;
          snprintf(batBuf, sizeof(batBuf), "Bat: %.2fV (%d%%)", g_batVoltage, pct);
        }
        display.setCursor(68, 64); display.print(batBuf);
      }
      drawBadgePill(68, 80, tr("Mant Arr: Abrir", "Hold Up: Open"), COL_BLUE_DARK, COL_ACCENT);
      drawDualFooter(tr("Arr: Inicio", "Up: Home"), COL_BORDER, COL_WHITE, tr("Abj: Atras", "Dn: Back"), COL_BORDER, COL_GRAY);
      break;

    case STATE_SETTINGS_MENU: {
      drawFrameAndHeader(tr("AJUSTES v" SIVAR_FW_VERSION, "SETTINGS v" SIVAR_FW_VERSION), COL_BLUE);
      const char* opts[4] = {
        tr("Idioma: Espanol", "Language: English"),
        tr("Ver 12 Palabras", "View 12 Words"),
        tr("Borrar Wallet", "Wipe Wallet"),
        tr("< Volver al Inicio", "< Back to Home")
      };
      int startIdx = settingsMenuOption - 1;
      if (startIdx < 0) startIdx = 0;
      if (startIdx > 1) startIdx = 1;
      for (int row = 0; row < 3; row++) {
        int idx = startIdx + row;
        int boxY = 33 + row * 25;
        int baseY = boxY + 16;
        bool isWipe = (idx == 2);
        if (settingsMenuOption == idx) {
          display.fillRoundRect(10, boxY, 220, 22, 6, isWipe ? COL_RED_DARK : COL_BLUE_DARK);
          display.drawRoundRect(10, boxY, 220, 22, 6, isWipe ? COL_RED : COL_BLUE);
          display.fillCircle(22, boxY + 11, 3, isWipe ? COL_RED : COL_ACCENT);
          drawFontLeft(&FreeSansBold9pt7b, opts[idx], 34, baseY, COL_WHITE);
        } else {
          display.fillRoundRect(10, boxY, 220, 22, 6, COL_CARD);
          display.drawRoundRect(10, boxY, 220, 22, 6, COL_BORDER);
          drawFontLeft(&FreeSans9pt7b, opts[idx], 34, baseY, isWipe ? COL_RED : COL_GRAY);
        }
      }
      drawDualFooter(tr("Mant Arr: Elegir", "Hold Up: Select"), COL_BLUE, COL_WHITE, tr("Arr/Abj: Mover", "Up/Dn: Move"), COL_BORDER, COL_GRAY);
      break;
    }

    case STATE_PROMPT_VIEW_SEED:
      drawFrameAndHeader(tr("RESPALDO SEED", "SEED BACKUP"), COL_BLUE);
      display.fillRoundRect(8, 33, 224, 73, 10, COL_CARD);
      display.drawRoundRect(8, 33, 224, 73, 10, COL_BORDER);
      drawIconKey(38, 69, COL_ACCENT);
      drawFontLeft(&FreeSansBold9pt7b, tr("Ver 12 Palabras", "View 12 Words"), 68, 56, COL_WHITE);
      display.setFont(NULL); display.setTextSize(1); display.setTextColor(COL_GRAY);
      display.setCursor(68, 66); display.print(tr("Protegido con tu PIN", "Protected by your PIN"));
      drawBadgePill(68, 80, tr("Mant Arr: Poner PIN", "Hold Up: Enter PIN"), COL_BLUE_DARK, COL_ACCENT);
      drawDualFooter(tr("Arr: Siguiente", "Up: Next"), COL_BORDER, COL_WHITE, tr("Abj: Atras", "Dn: Back"), COL_BORDER, COL_GRAY);
      break;

    case STATE_PROMPT_DELETE:
      drawFrameAndHeader(tr("RESET FABRICA", "FACTORY RESET"), COL_RED);
      display.fillRoundRect(8, 33, 224, 73, 10, COL_CARD);
      display.drawRoundRect(8, 33, 224, 73, 10, COL_RED_DARK);
      drawIconTrash(38, 69);
      drawFontLeft(&FreeSansBold9pt7b, tr("Borrar Wallet", "Wipe Wallet"), 68, 56, COL_WHITE);
      display.setFont(NULL); display.setTextSize(1); display.setTextColor(COL_GRAY);
      display.setCursor(68, 66); display.print(tr("Elimina llave del chip", "Erases key from chip"));
      drawBadgePill(68, 80, tr("Mant Arr: Borrar", "Hold Up: Wipe"), COL_RED_DARK, COL_RED);
      drawDualFooter(tr("Arr: Inicio", "Up: Home"), COL_BORDER, COL_WHITE, tr("Abj: Atras", "Dn: Back"), COL_BORDER, COL_GRAY);
      break;

    case STATE_CONFIRM_DELETE:
      drawFrameAndHeader(tr("CONFIRMAR BORRADO", "CONFIRM WIPE"), COL_RED);
      drawFontCentered(&FreeSans9pt7b, tr("Deseas eliminarla?", "Erase this wallet?"), 46, COL_WHITE);
      display.setFont(&FreeSansBold12pt7b);
      display.setTextSize(1);
      if (!deleteSelectionIsYes) {
        display.fillRoundRect(28, 62, 82, 38, 6, COL_BLUE);
        display.setTextColor(COL_WHITE); display.setCursor(50, 88); display.print("NO");
        display.drawRoundRect(130, 62, 82, 38, 6, COL_GRAY);
        display.setTextColor(COL_GRAY);  display.setCursor(150, 88); display.print(tr("SI", "YES"));
      } else {
        display.drawRoundRect(28, 62, 82, 38, 6, COL_GRAY);
        display.setTextColor(COL_GRAY);  display.setCursor(50, 88); display.print("NO");
        display.fillRoundRect(130, 62, 82, 38, 6, COL_RED);
        display.setTextColor(COL_WHITE); display.setCursor(150, 88); display.print(tr("SI", "YES"));
      }
      drawFooterHint(tr("Arr: Cambiar / Mant: OK", "Up: Toggle / Hold: OK"), COL_RED);
      break;

    case STATE_PSBT_REVIEW: {
      uint8_t accent = psbtHighFee ? COL_RED : COL_BLUE;
      char hdr[28];
      if (psbtDestCount > 1) snprintf(hdr, sizeof(hdr), "%s [%d/%d]", psbtHighFee ? "!FEE ALTO!" : "ENVIAR BTC", psbtReviewDestIdx + 1, psbtDestCount);
      else snprintf(hdr, sizeof(hdr), "%s", psbtHighFee ? "!FEE ALTO! BTC" : "CONFIRMAR BTC");
      drawFrameAndHeader(hdr, accent);
      String curAddr = psbtDestAddress;
      uint64_t curAmount = psbtAmountSats;
      if (psbtDestCount > 1 && psbtReviewDestIdx < psbtDestCount && psbtReviewDestIdx < MAX_PSBT_DESTS) {
        curAddr = psbtDestList[psbtReviewDestIdx].address;
        curAmount = psbtDestList[psbtReviewDestIdx].amount;
      }
      // Tarjeta de monto + USD + Fee
      display.fillRoundRect(6, 30, 228, 50, 7, COL_CARD);
      display.drawRoundRect(6, 30, 228, 50, 7, psbtHighFee ? COL_RED : COL_BORDER);
      char btcBuf[28];
      formatBtcFromSats(curAmount, btcBuf, sizeof(btcBuf));
      drawFontLeft(&FreeSansBold9pt7b, btcBuf, 14, 48, COL_GREEN);
      display.setFont(NULL);
      display.setTextSize(1);
      if (g_usdPriceHint > 0.0) {
        char usdBuf[24], feeUsdBuf[20], feeBuf[46];
        formatUsdApprox(((double)curAmount / 1e8) * g_usdPriceHint, usdBuf, sizeof(usdBuf));
        formatUsdApprox(((double)psbtFeeSats / 1e8) * g_usdPriceHint, feeUsdBuf, sizeof(feeUsdBuf));
        display.setTextColor(COL_WHITE);
        display.setCursor(14, 54);
        display.printf("%s USD", usdBuf);
        snprintf(feeBuf, sizeof(feeBuf), "Fee: %llu sat (%s)%s", (unsigned long long)psbtFeeSats, feeUsdBuf, psbtHighFee ? " !" : "");
        display.setTextColor(psbtHighFee ? COL_RED : COL_ACCENT);
        display.setCursor(14, 67);
        display.print(feeBuf);
      } else {
        char feeBuf[36];
        snprintf(feeBuf, sizeof(feeBuf), "Fee: %llu sat%s", (unsigned long long)psbtFeeSats, psbtHighFee ? " (!)" : "");
        display.setTextColor(psbtHighFee ? COL_RED : COL_ACCENT);
        display.setCursor(14, 62);
        display.print(feeBuf);
      }
      // Dirección destino abajo en alto contraste
      int addrLen = curAddr.length();
      int split = (addrLen <= 42) ? 21 : 31;
      display.setTextColor(COL_GRAY);
      display.setCursor(8, 84);
      display.print("Para:");
      display.setTextColor(COL_WHITE);
      display.setCursor(40, 84);
      display.print(curAddr.substring(0, min(addrLen, split)));
      if (addrLen > split) {
        display.setCursor(40, 96);
        display.print(curAddr.substring(split));
      }
      if (psbtDestCount > 1 && !psbtAllDestsReviewed) {
        drawDualFooter("Arr: Sig dest", COL_BLUE, COL_WHITE, "Abj: Cancelar", COL_RED_DARK, COL_RED);
      } else {
        drawDualFooter("Mant Arr: Firmar", COL_GREEN_DARK, COL_GREEN, "Abj: Cancelar", COL_RED_DARK, COL_RED);
      }
      break;
    }

    case STATE_MC_TX_REVIEW: {
      char hdr[28];
      String dAddr;
      char amtBuf[44];
      char feeBuf[44];
      double amtVal = 0.0;
      if (g_pendingSignType == SIGN_EVM_TX) {
        snprintf(hdr, sizeof(hdr), "%s: %s", g_parsedEvmTx.chainName, g_parsedEvmTx.assetSymbol);
        snprintf(amtBuf, sizeof(amtBuf), "%s %s", g_parsedEvmTx.amountStr, g_parsedEvmTx.assetSymbol);
        snprintf(feeBuf, sizeof(feeBuf), "Fee: %s", g_parsedEvmTx.maxFeeStr);
        dAddr = String(g_parsedEvmTx.destAddr);
        amtVal = atof(g_parsedEvmTx.amountStr);
      } else if (g_pendingSignType == SIGN_XRP_TX) {
        if (g_parsedXrpTx.isTrustSet) {
          snprintf(hdr, sizeof(hdr), "XRPL: ACTIVAR RLUSD");
          snprintf(amtBuf, sizeof(amtBuf), "TrustLine RLUSD");
        } else {
          snprintf(hdr, sizeof(hdr), "XRPL: %s", g_parsedXrpTx.assetSymbol);
          snprintf(amtBuf, sizeof(amtBuf), "%s %s", g_parsedXrpTx.amountStr, g_parsedXrpTx.assetSymbol);
          amtVal = atof(g_parsedXrpTx.amountStr);
        }
        if (g_parsedXrpTx.hasDestTag) {
          snprintf(feeBuf, sizeof(feeBuf), "Tag:%lu Fee:%s XRP", (unsigned long)g_parsedXrpTx.destTag, g_parsedXrpTx.feeStr);
        } else {
          snprintf(feeBuf, sizeof(feeBuf), "Fee: %s XRP", g_parsedXrpTx.feeStr);
        }
        dAddr = String(g_parsedXrpTx.destAddr);
      } else {
        snprintf(hdr, sizeof(hdr), "SOLANA: %s", g_parsedSolTx.assetSymbol);
        snprintf(amtBuf, sizeof(amtBuf), "%s %s", g_parsedSolTx.amountStr, g_parsedSolTx.assetSymbol);
        snprintf(feeBuf, sizeof(feeBuf), "Fee: ~0.000005 SOL");
        dAddr = String(g_parsedSolTx.destAddr);
        amtVal = atof(g_parsedSolTx.amountStr);
      }
      drawFrameAndHeader(hdr, COL_BLUE);
      display.fillRoundRect(6, 30, 228, 50, 7, COL_CARD);
      display.drawRoundRect(6, 30, 228, 50, 7, COL_BORDER);
      drawFontLeft(&FreeSansBold9pt7b, amtBuf, 14, 48, COL_GREEN);
      display.setFont(NULL);
      display.setTextSize(1);
      if (g_usdPriceHint > 0.0) {
        char usdBuf[24];
        formatUsdApprox(amtVal * g_usdPriceHint, usdBuf, sizeof(usdBuf));
        display.setTextColor(COL_WHITE);
        display.setCursor(14, 54);
        display.printf("%s USD", usdBuf);
        display.setTextColor(COL_ACCENT);
        display.setCursor(14, 67);
        display.print(feeBuf);
      } else {
        display.setTextColor(COL_ACCENT);
        display.setCursor(14, 62);
        display.print(feeBuf);
      }
      display.setTextColor(COL_GRAY);
      display.setCursor(8, 84);
      display.print("Para:");
      display.setTextColor(COL_WHITE);
      display.setCursor(40, 84);
      display.print(dAddr.substring(0, min((int)dAddr.length(), 22)));
      if (dAddr.length() > 22) {
        display.setCursor(40, 96);
        display.print(dAddr.substring(22));
      }
      drawDualFooter("Mant Arr: Firmar", COL_GREEN_DARK, COL_GREEN, "Abj: Cancelar", COL_RED_DARK, COL_RED);
      break;
    }

    case STATE_PSBT_SIGNED_SUCCESS:
      drawFrameAndHeader("FIRMADO", COL_GREEN);
      display.fillCircle(120, 56, 20, COL_GREEN_DARK);
      display.drawCircle(120, 56, 20, COL_GREEN);
      display.drawLine(111, 56, 117, 62, COL_GREEN);
      display.drawLine(111, 57, 117, 63, COL_GREEN);
      display.drawLine(117, 62, 129, 49, COL_GREEN);
      display.drawLine(117, 63, 129, 50, COL_GREEN);
      drawFontCentered(&FreeSansBold9pt7b, "Transaccion Enviada", 94, COL_WHITE);
      drawDualFooter("Arr: Inicio", COL_GREEN_DARK, COL_GREEN, "", COL_CARD, COL_GRAY);
      break;
  }

  display.setFont(NULL);
  display.display();
}

// ==========================================
// RENDERIZADOR QR CENTRADO (240x135)
// ==========================================
static const char* g_qrLabelL1 = "";
static const char* g_qrLabelL2 = "";

void displayCenteredQRCodeOnOLED(esp_qrcode_handle_t qrcode) {
  int size = esp_qrcode_get_size(qrcode);
  int quiet = 4;
  int scale = 1;
  while ((size * (scale + 1)) + (quiet * 2) <= SCREEN_HEIGHT - 4 && scale < 4) scale++;
  int totalSize = size * scale + (quiet * 2);
  int startX = (SCREEN_WIDTH - totalSize) / 2;
  int startY = (SCREEN_HEIGHT - totalSize) / 2;
  if (startY < 0) startY = 0;
  display.fillRect(startX, startY, totalSize, totalSize, COL_WHITE);
  for (int y = 0; y < size; y++)
    for (int x = 0; x < size; x++)
      if (esp_qrcode_get_module(qrcode, x, y))
        display.fillRect(startX + quiet + x * scale, startY + quiet + y * scale, scale, scale, COL_BLACK);
  if (startX >= 36) {
    display.setFont(NULL);
    display.setTextSize(1);
    display.setTextColor(COL_ACCENT); display.setCursor(8, 52);  display.print(g_qrLabelL1);
    display.setTextColor(COL_WHITE);  display.setCursor(8, 68);  display.print(g_qrLabelL2);
    display.setTextColor(COL_ACCENT); display.setCursor(SCREEN_WIDTH - 32, 52); display.print("SIG");
    display.setTextColor(COL_WHITE);  display.setCursor(SCREEN_WIDTH - 24, 68); display.print(">>");
  }
}

void drawCenteredQRCode(const char* text, const char* label1, const char* label2) {
  if (!text || strlen(text) == 0) {
    display.clearDisplay();
    drawFrameAndHeader("DESBLOQUEO PIN", COL_BLUE);
    drawFontCentered(&FreeSans9pt7b, "Falta PIN para activar", 56, COL_WHITE);
    drawFontCentered(&FreeSans9pt7b, "tus codigos QR.", 80, COL_GRAY);
    drawFooterHint("Mant ARRIBA: Poner PIN", COL_BLUE);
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
  if (strlen(g_mnemonic) == 0)
    return;

  {
    HDPrivateKey hd(g_mnemonic, g_passphrase);
    hd.fingerprint(g_masterFingerprint);
    g_hasMasterFingerprint = true;

    HDPrivateKey account = hd.derive("m/84'/0'/0'");

    char zpubBuf[120];
    account.xpub(zpubBuf, sizeof(zpubBuf));
    currentZpub = String(zpubBuf);

    derivePublicAddress();

    // Derivación EVM estándar BIP-44: m/44'/60'/0'/0/0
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

    // Derivación Solana estándar SLIP-0010 Ed25519: m/44'/501'/0'/0'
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
    // Hardening: Derivación 100% pública usando zpub, sin exponer llaves
    // privadas en RAM
    HDPublicKey hdPub(currentZpub.c_str());
    HDPublicKey recPub =
        hdPub.child(currentAddressChange).child(currentAddressIndex);
    char addrBuf[90];
    recPub.segwitAddress(addrBuf, sizeof(addrBuf));
    currentAddress = String(addrBuf);
  }
}

// ==========================================
// PERSISTENCIA Y CIFRADO ROBUSTO (AES-256-CTR + HMAC-SHA256 + PBKDF2 60,000
// ITER)
// ==========================================
void executeMultiChainSigning() {
  PendingSignType stype = g_pendingSignType;
  g_pendingSignType = SIGN_NONE;

  if (stype == SIGN_SOL_UNLOCK) {
    showToast("SOLANA UNLOCK", "Verificando clave...", nullptr, COL_BLUE);
    String expectedZpub = currentZpub;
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
      showToast("PASSPHRASE ERROR", "No coincide ZPUB", nullptr, COL_RED);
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
    g_solWarmUntilUs = esp_timer_get_time() + 30000000LL;
    if (bleActive) sendBleData("SOL_READY\n");
    else Serial.println("SOL_READY");
    showToast("SOLANA LISTO", "Esperando TX (30s)...", nullptr, COL_GREEN);
    currentState = STATE_READY_HOME;
    flushButton();
    return;
  }

  if (stype == SIGN_INIT_MC) {
    showToast("ACTIVANDO MULTI-CHAIN", "Derivando claves...", nullptr, COL_BLUE);
    String expectedZpub = currentZpub;
    deriveWalletKeys();
    bool match = (expectedZpub.length() == 0 || currentZpub == expectedZpub);
    clearSecretsRAM();
    if (!match) {
      currentZpub = expectedZpub;
      currentEvmAddress = "";
      currentSolAddress = "";
      currentXrpAddress = "";
      showToast("PASSPHRASE ERROR", "No coincide ZPUB", nullptr, COL_RED);
      delay(2000);
      if (bleActive) sendBleData("ERROR:PASSPHRASE_MISMATCH\n");
      else Serial.println("ERROR:PASSPHRASE_MISMATCH");
      currentState = STATE_READY_HOME;
      flushButton(); renderScreen();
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
    showToast("MULTI-CHAIN OK!", "EVM, SOL y XRP listos", nullptr, COL_GREEN);
    delay(1500);
    currentState = STATE_READY_HOME;
    flushButton(); renderScreen();
    return;
  }

  const char* signTitle = (stype == SIGN_EVM_TX) ? "FIRMANDO EVM" : (stype == SIGN_XRP_TX ? "FIRMANDO XRP" : "FIRMANDO SOLANA");
  showToast(signTitle, "Generando firma...", nullptr, COL_BLUE);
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
    evmKey.wipe(); root.wipe();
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
      // Seguridad crítica: verificar que el Account en la TX corresponde exactamente a nuestra clave m/44'/144'/0'/0/0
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
    xrpKey.wipe(); root.wipe();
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
    showToast("ERROR DE FIRMA", "Fallo cripto", nullptr, COL_RED);
    delay(2000);
    if (bleActive) { sendBleData("ERROR:SIGN_FAILED\n"); stopBle(); }
    else Serial.println("ERROR:SIGN_FAILED");
    currentState = STATE_READY_HOME;
    flushButton();
    return;
  }

  if (bleActive) { sendBleData(outResp); delay(300); stopBle(); }
  else Serial.print(outResp);

  showToast("PAGO FIRMADO!", stype == SIGN_EVM_TX ? "Red EVM OK" : (stype == SIGN_XRP_TX ? "XRP Ledger OK" : "Red Solana OK"), "Enviado con exito", COL_GREEN);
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

  showToast("FIRMANDO RETIRO", "Generando firmas ECDSA...", nullptr, COL_BLUE);

  uint8_t count = 0;
  {
    HDPrivateKey root(g_mnemonic, g_passphrase);
    count = signPSBTRobust(g_currentPsbt, root);

    // Si la cartera usa passphrase y aún no teníamos guardado el master
    // fingerprint (mfp), verificar criptográficamente que la cuenta m/84'/0'/0'
    // coincide con currentZpub antes de persistir mfp.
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
    showToast("ERROR DE FIRMA", "0 firmas validas", nullptr, COL_RED);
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
  drawFrameAndHeader("PAGO FIRMADO!", COL_GREEN);
  char sigBuf[32];
  snprintf(sigBuf, sizeof(sigBuf), "Firmas OK: %d", count);
  drawFontCentered(&FreeSansBold9pt7b, sigBuf, 56, COL_GREEN);
  drawFontCentered(&FreeSans9pt7b, "Enviado con exito", 80, COL_WHITE);
  drawFooterHint("Arr: Salir", COL_GREEN);
  display.setFont(NULL);
  display.display();

  currentState = STATE_PSBT_SIGNED_SUCCESS;
  flushButton();
}

void saveWalletToNVS(const char *pinStr) {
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
  // HARDENING ANTI-FUERZA-BRUTA OFFLINE (chip-off): 600k iteraciones hacen que
  // crackear un PIN de 6 digitos con GPU desde un volcado de flash pase de
  // MINUTOS a DIAS-SEMANAS. El costo se paga una sola vez al crear/desbloquear.
  // Retrocompatible: cada wallet guarda su propio kdf_iter en NVS y
  // verifyPinAndDecrypt() usa el valor almacenado.
  deriveKeysFromPin(pinStr, strlen(pinStr), salt, aesKey, hmacKey, 600000,
                    drawKdfProgress); // con barra de progreso en OLED

  // Hardening: En NVS SOLO se almacena el mnemónico (12 palabras) cifrado con
  // AES-CTR y autenticado con HMAC-SHA256. La Passphrase NUNCA se escribe en
  // memoria flash persistente ni se guarda ningún hash de ella. NOTA DE MODELO
  // DE AMENAZA: el PIN solo protege el mnemónico en reposo. La passphrase
  // BIP-39 es el segundo factor real: sin ella, el mnemónico crackeado deriva a
  // una wallet VACIA. Usar passphrase aleatoria de 8+ caracteres es OBLIGATORIO
  // para fondos de largo plazo.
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
                        (const unsigned char *)g_mnemonic, encPayload);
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
  // NUNCA se guarda salt_pass ni hmac_pass en Flash. Sin oráculo de
  // verificación, un atacante con un volcado de Flash no puede ejecutar fuerza
  // bruta offline por GPU.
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

bool verifyPinAndDecrypt(const char *pinStr) {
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
  uint32_t kdfIter = prefs.getUInt(
      "kdf_iter", 15000); // 15,000 para retrocompatibilidad, 60,000 nuevo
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
  deriveKeysFromPin(pinStr, strlen(pinStr), salt, aesKey, hmacKey, kdfIter,
                    drawKdfProgress); // con barra de progreso en OLED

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

  // Buffer decPayload[193] para prevenir off-by-one con terminator nulo en
  // payloadLen = 192
  uint8_t decPayload[193] = {0};
  uint8_t stream_block[16] = {0};
  size_t nc_off = 0;
  uint8_t iv_copy[16];
  memcpy(iv_copy, iv, 16);

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, aesKey, 256);
  mbedtls_aes_crypt_ctr(&aes, payloadLen, &nc_off, iv_copy, stream_block,
                        encPayload, decPayload);
  mbedtls_aes_free(&aes);

  secureZero(aesKey, sizeof(aesKey));
  secureZero(hmacKey, sizeof(hmacKey));
  secureZero(calcHmac, sizeof(calcHmac));

  decPayload[payloadLen] = '\0';
  char *newlinePtr = strchr((char *)decPayload, '\n');
  if (newlinePtr != nullptr) {
    // Formato legacy: contenía mnemonic + "\n" + passphrase
    *newlinePtr = '\0';
    strncpy(g_mnemonic, (char *)decPayload, sizeof(g_mnemonic) - 1);
    g_mnemonic[sizeof(g_mnemonic) - 1] = '\0';
    strncpy(g_passphrase, newlinePtr + 1, sizeof(g_passphrase) - 1);
    g_passphrase[sizeof(g_passphrase) - 1] = '\0';
    secureZero(decPayload, sizeof(decPayload));

    // Migración automática e instantánea al nuevo esquema hardened (60k iter +
    // passphrase fuera de flash)
    saveWalletToNVS(pinStr);
  } else {
    // Formato hardened: el payload es SOLO el mnemónico
    strncpy(g_mnemonic, (char *)decPayload, sizeof(g_mnemonic) - 1);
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
      if (wLen >= sizeof(g_mnemonicWords[wordIdx]))
        wLen = sizeof(g_mnemonicWords[wordIdx]) - 1;
      strncpy(g_mnemonicWords[wordIdx], g_mnemonic + startIdx, wLen);
      g_mnemonicWords[wordIdx][wLen] = '\0';
      wordIdx++;
      startIdx = i + 1;
    }
  }

  // Blindaje contra corrupción de zpub/addr0/mfp en wallets con Passphrase:
  // NUNCA auto-derivar si g_hasPassphrase es true y g_passphrase está vacía
  // (strlen == 0), para no sobrescribir Flash con la clave pública de la
  // cartera señuelo (sin passphrase).
  if ((currentZpub.length() == 0 || !g_hasMasterFingerprint || currentEvmAddress.length() == 0 || currentSolAddress.length() == 0 || currentXrpAddress.length() == 0) &&
      (!g_hasPassphrase || strlen(g_passphrase) > 0)) {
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

  // Borrado físico real de todos los sectores de memoria Flash en NVS
  // (anti-forense)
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
