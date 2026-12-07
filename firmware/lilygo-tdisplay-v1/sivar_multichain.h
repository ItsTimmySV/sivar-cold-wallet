#ifndef SIVAR_MULTICHAIN_H
#define SIVAR_MULTICHAIN_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <mbedtls/sha256.h>
#include <mbedtls/sha512.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>

// ============================================================================
// SIVAR COLD WALLET — MODULO CRIPTOGRAFICO MULTI-CHAIN (EVM + SOLANA)
// - EVM (Ethereum, Arbitrum, Polygon, Base, Optimism, BSC):
//     BIP-44 m/44'/60'/0'/0/0, EIP-55 checksum, EIP-1559 (Type 2) RLP parser
//     + registro oficial de contratos USDC/USDT (verificación en pantalla)
// - Solana (SOL, USDC SPL, USDT SPL):
//     SLIP-0010 Ed25519 m/44'/501'/0'/0' (estándar Phantom / Ledger)
//     TweetNaCl Ed25519 (RFC 8032, tiempo constante) + parser de mensajes Solana
// ============================================================================

namespace SivarMC {

static inline void zeroize(void* p, size_t n) {
  if (p && n) mbedtls_platform_zeroize(p, n);
}

static inline int hexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

static size_t hexToBytes(const char* hex, uint8_t* out, size_t maxOut) {
  if (!hex) return 0;
  if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex += 2;
  size_t len = strlen(hex);
  if (len % 2 != 0) return 0;
  size_t n = len / 2;
  if (n > maxOut) return 0;
  for (size_t i = 0; i < n; i++) {
    int hi = hexVal(hex[2 * i]);
    int lo = hexVal(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return 0;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return n;
}

static void bytesToHex(const uint8_t* in, size_t len, char* outLower) {
  static const char lut[] = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    outLower[2 * i]     = lut[(in[i] >> 4) & 0x0F];
    outLower[2 * i + 1] = lut[in[i] & 0x0F];
  }
  outLower[2 * len] = '\0';
}

// ============================================================================
// 1. TWEETNACL ED25519 (RFC 8032, dominio público, usando mbedtls_sha512)
// ============================================================================
namespace Ed25519 {

typedef int64_t gf[16];
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t i64;

static const gf gf0 = {0};
static const gf gf1 = {1};
static const gf D = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
                     0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203};
static const gf D2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                      0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406};
static const gf X = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
                     0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169};
static const gf Y = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                     0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666};

static void sha512(u8 out[64], const u8* m, size_t n) {
  mbedtls_sha512(m, n, out, 0);
}

static void set25519(gf r, const gf a) {
  for (int i = 0; i < 16; i++) r[i] = a[i];
}

static void car25519(gf o) {
  for (int i = 0; i < 16; i++) {
    o[i] += (1LL << 16);
    i64 c = o[i] >> 16;
    o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
    o[i] -= (i64)((uint64_t)c << 16);
  }
}

static void sel25519(gf p, gf q, int b) {
  i64 c = ~(b - 1);
  for (int i = 0; i < 16; i++) {
    i64 t = c & (p[i] ^ q[i]);
    p[i] ^= t;
    q[i] ^= t;
  }
}

static void pack25519(u8* o, const gf n) {
  gf m, t;
  for (int i = 0; i < 16; i++) t[i] = n[i];
  car25519(t); car25519(t); car25519(t);
  for (int j = 0; j < 2; j++) {
    m[0] = t[0] - 0xffed;
    for (int i = 1; i < 15; i++) {
      m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
      m[i - 1] &= 0xffff;
    }
    m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
    int b = (int)((m[15] >> 16) & 1);
    m[14] &= 0xffff;
    sel25519(t, m, 1 - b);
  }
  for (int i = 0; i < 16; i++) {
    o[2 * i] = (u8)(t[i] & 0xff);
    o[2 * i + 1] = (u8)(t[i] >> 8);
  }
}

static void A(gf o, const gf a, const gf b) {
  for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}
static void Z(gf o, const gf a, const gf b) {
  for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}
static void M(gf o, const gf a, const gf b) {
  i64 t[31];
  for (int i = 0; i < 31; i++) t[i] = 0;
  for (int i = 0; i < 16; i++)
    for (int j = 0; j < 16; j++)
      t[i + j] += a[i] * b[j];
  for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
  for (int i = 0; i < 16; i++) o[i] = t[i];
  car25519(o);
  car25519(o);
}
static void S(gf o, const gf a) { M(o, a, a); }

static void inv25519(gf o, const gf i) {
  gf c;
  for (int a = 0; a < 16; a++) c[a] = i[a];
  for (int a = 253; a >= 0; a--) {
    S(c, c);
    if (a != 2 && a != 4) M(c, c, i);
  }
  for (int a = 0; a < 16; a++) o[a] = c[a];
}

static u8 par25519(const gf a) {
  u8 d[32];
  pack25519(d, a);
  return d[0] & 1;
}

static void add(gf p[4], gf q[4]) {
  gf a, b, c, d, t, e, f, g, h;
  Z(a, p[1], p[0]);
  Z(t, q[1], q[0]);
  M(a, a, t);
  A(b, p[0], p[1]);
  A(t, q[0], q[1]);
  M(b, b, t);
  M(c, p[3], q[3]);
  M(c, c, D2);
  M(d, p[2], q[2]);
  A(d, d, d);
  Z(e, b, a);
  Z(f, d, c);
  A(g, d, c);
  A(h, b, a);
  M(p[0], e, f);
  M(p[1], h, g);
  M(p[2], g, f);
  M(p[3], e, h);
}

static void cswap(gf p[4], gf q[4], u8 b) {
  for (int i = 0; i < 4; i++) sel25519(p[i], q[i], b);
}

static void pack(u8 r[32], gf p[4]) {
  gf tx, ty, zi;
  inv25519(zi, p[2]);
  M(tx, p[0], zi);
  M(ty, p[1], zi);
  pack25519(r, ty);
  r[31] ^= par25519(tx) << 7;
}

static void scalarmult(gf p[4], gf q[4], const u8* s) {
  set25519(p[0], gf0);
  set25519(p[1], gf1);
  set25519(p[2], gf1);
  set25519(p[3], gf0);
  for (int i = 255; i >= 0; --i) {
    u8 b = (s[i / 8] >> (i & 7)) & 1;
    cswap(p, q, b);
    add(q, p);
    add(p, p);
    cswap(p, q, b);
  }
}

static void scalarbase(gf p[4], const u8* s) {
  gf q[4];
  set25519(q[0], X);
  set25519(q[1], Y);
  set25519(q[2], gf1);
  M(q[3], X, Y);
  scalarmult(p, q, s);
}

static const u64 L[32] = {
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
  0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10
};

static void modL(u8* r, i64 x[64]) {
  for (int i = 63; i >= 32; --i) {
    i64 carry = 0;
    int j;
    for (j = i - 32; j < i - 12; ++j) {
      x[j] += carry - 16 * x[i] * (i64)L[j - (i - 32)];
      carry = (x[j] + 128) >> 8;
      x[j] -= (i64)((uint64_t)carry << 8);
    }
    x[j] += carry;
    x[i] = 0;
  }
  i64 carry = 0;
  for (int j = 0; j < 32; j++) {
    x[j] += carry - (x[31] >> 4) * (i64)L[j];
    carry = x[j] >> 8;
    x[j] &= 255;
  }
  for (int j = 0; j < 32; j++) x[j] -= carry * (i64)L[j];
  for (int i = 0; i < 32; i++) {
    x[i + 1] += x[i] >> 8;
    r[i] = (u8)(x[i] & 255);
  }
}

static void reduce(u8 r[64]) {
  i64 x[64];
  for (int i = 0; i < 64; i++) x[i] = (u64)r[i];
  for (int i = 0; i < 64; i++) r[i] = 0;
  modL(r, x);
}

// Deriva clave pública Ed25519 (32 bytes) a partir de semilla privada (32 bytes)
static void publicKeyFromSeed(const u8 seed32[32], u8 pk32[32]) {
  u8 d[64];
  gf p[4];
  sha512(d, seed32, 32);
  d[0] &= 248;
  d[31] &= 127;
  d[31] |= 64;
  scalarbase(p, d);
  pack(pk32, p);
  zeroize(d, sizeof(d));
}

// Firma Ed25519 detached (64 bytes) sobre mensaje arbitrario m[0..mlen-1]
static void signDetached(const u8 seed32[32], const u8* m, size_t mlen, u8 sig64[64]) {
  u8 d[64], pk[32], r[64], h[64];
  i64 x[64];
  gf p[4];

  sha512(d, seed32, 32);
  d[0] &= 248;
  d[31] &= 127;
  d[31] |= 64;
  scalarbase(p, d);
  pack(pk, p);

  // r = SHA512(d[32..63] || m)
  mbedtls_sha512_context ctx;
  mbedtls_sha512_init(&ctx);
  mbedtls_sha512_starts(&ctx, 0);
  mbedtls_sha512_update(&ctx, d + 32, 32);
  mbedtls_sha512_update(&ctx, m, mlen);
  mbedtls_sha512_finish(&ctx, r);
  mbedtls_sha512_free(&ctx);

  reduce(r);
  scalarbase(p, r);
  pack(sig64, p); // R = sig64[0..31]

  // h = SHA512(R || pk || m)
  mbedtls_sha512_init(&ctx);
  mbedtls_sha512_starts(&ctx, 0);
  mbedtls_sha512_update(&ctx, sig64, 32);
  mbedtls_sha512_update(&ctx, pk, 32);
  mbedtls_sha512_update(&ctx, m, mlen);
  mbedtls_sha512_finish(&ctx, h);
  mbedtls_sha512_free(&ctx);

  reduce(h);

  for (int i = 0; i < 64; i++) x[i] = 0;
  for (int i = 0; i < 32; i++) x[i] = (u64)r[i];
  for (int i = 0; i < 32; i++)
    for (int j = 0; j < 32; j++)
      x[i + j] += (u64)h[i] * (u64)d[j];
  modL(sig64 + 32, x); // S = sig64[32..63]

  zeroize(d, sizeof(d));
  zeroize(r, sizeof(r));
  zeroize(h, sizeof(h));
  zeroize(x, sizeof(x));
}

} // namespace Ed25519

// ============================================================================
// 2. SLIP-0010 ED25519 HD DERIVATION (Solana m/44'/501'/0'/0')
// ============================================================================
static void hmacSha512(const uint8_t* key, size_t keyLen,
                       const uint8_t* data, size_t dataLen, uint8_t out64[64]) {
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA512), 1);
  mbedtls_md_hmac_starts(&ctx, key, keyLen);
  mbedtls_md_hmac_update(&ctx, data, dataLen);
  mbedtls_md_hmac_finish(&ctx, out64);
  mbedtls_md_free(&ctx);
}

// Deriva clave privada Ed25519 de 32 bytes para Solana en m/44'/501'/0'/0'
static void deriveSolanaKeyFromBip39Seed(const uint8_t bip39Seed64[64], uint8_t outPriv32[32]) {
  static const char masterKey[] = "ed25519 seed";
  uint8_t I[64];
  hmacSha512((const uint8_t*)masterKey, 12, bip39Seed64, 64, I);

  uint8_t k[32], c[32];
  memcpy(k, I, 32);
  memcpy(c, I + 32, 32);

  // Ruta estándar Solana (Phantom / Solflare / Ledger): m/44'/501'/0'/0'
  const uint32_t path[4] = {
    0x80000000UL | 44UL,
    0x80000000UL | 501UL,
    0x80000000UL | 0UL,
    0x80000000UL | 0UL
  };

  uint8_t data[37];
  for (int i = 0; i < 4; i++) {
    data[0] = 0x00;
    memcpy(data + 1, k, 32);
    data[33] = (uint8_t)((path[i] >> 24) & 0xFF);
    data[34] = (uint8_t)((path[i] >> 16) & 0xFF);
    data[35] = (uint8_t)((path[i] >> 8) & 0xFF);
    data[36] = (uint8_t)(path[i] & 0xFF);
    hmacSha512(c, 32, data, 37, I);
    memcpy(k, I, 32);
    memcpy(c, I + 32, 32);
  }

  memcpy(outPriv32, k, 32);
  zeroize(I, sizeof(I));
  zeroize(k, sizeof(k));
  zeroize(c, sizeof(c));
  zeroize(data, sizeof(data));
}

// Base58 encoder independiente (para direcciones Solana de 32 bytes)
static size_t encodeBase58(const uint8_t* data, size_t len, char* out, size_t maxOut) {
  static const char ALPHABET[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  size_t zeros = 0;
  while (zeros < len && data[zeros] == 0) zeros++;

  size_t size = (len - zeros) * 138 / 100 + 1;
  uint8_t buf[128];
  if (size > sizeof(buf)) return 0;
  memset(buf, 0, size);

  size_t length = 0;
  for (size_t i = zeros; i < len; i++) {
    int carry = data[i];
    size_t j = 0;
    for (int it = (int)size - 1; (carry != 0 || j < length) && it >= 0; it--, j++) {
      carry += 256 * buf[it];
      buf[it] = (uint8_t)(carry % 58);
      carry /= 58;
    }
    length = j;
  }

  size_t it = size - length;
  while (it < size && buf[it] == 0) it++;

  size_t outLen = zeros + (size - it);
  if (outLen + 1 > maxOut) return 0;

  size_t pos = 0;
  for (size_t i = 0; i < zeros; i++) out[pos++] = '1';
  for (; it < size; it++) out[pos++] = ALPHABET[buf[it]];
  out[pos] = '\0';
  return pos;
}

// ============================================================================
// 2b. KECCAK-256 AUTOCONTENIDO (Ethereum / EVM — estándar FIPS pre-SHA3 0x01)
// ============================================================================
static inline uint64_t rotl64(uint64_t x, int s) { return (x << s) | (x >> (64 - s)); }

static void keccakF1600(uint64_t st[25]) {
  static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
  };
  static const int RHO[24] = {1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44};
  static const int KPILANE[24] = {10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1};

  for (int r = 0; r < 24; r++) {
    uint64_t bc[5];
    for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    for (int i = 0; i < 5; i++) {
      uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
    }
    uint64_t t = st[1];
    for (int i = 0; i < 24; i++) {
      int j = KPILANE[i];
      bc[0] = st[j];
      st[j] = rotl64(t, RHO[i]);
      t = bc[0];
    }
    for (int j = 0; j < 25; j += 5) {
      for (int i = 0; i < 5; i++) bc[i] = st[j + i];
      for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
    }
    st[0] ^= RC[r];
  }
}

static void keccak256(const unsigned char* data, size_t len, unsigned char out[32]) {
  uint64_t st[25];
  memset(st, 0, sizeof(st));
  const size_t rate = 136; // 1088 bits para Keccak-256
  uint8_t* stBytes = (uint8_t*)st;
  size_t pos = 0;
  for (size_t i = 0; i < len; i++) {
    stBytes[pos++] ^= data[i];
    if (pos == rate) {
      keccakF1600(st);
      pos = 0;
    }
  }
  stBytes[pos] ^= 0x01; // Padding Keccak original (Ethereum)
  stBytes[rate - 1] ^= 0x80;
  keccakF1600(st);
  memcpy(out, stBytes, 32);
  zeroize(st, sizeof(st));
}

// ============================================================================
// 3. UTILIDADES EVM: EIP-55 CHECKSUM + RLP EIP-1559 PARSER + REGISTRO USDC/USDT
// ============================================================================
// Formatea dirección EVM de 20 bytes en formato EIP-55 checksummed ("0x...")
// Requiere puntero a keccak256Fn(in, len, out32)
typedef void (*Keccak256Fn)(const unsigned char* data, size_t len, unsigned char* digest);

static void formatEip55Address(const uint8_t addr20[20], char out43[43], Keccak256Fn keccakFn) {
  char lower[41];
  bytesToHex(addr20, 20, lower);
  uint8_t hash[32];
  keccakFn((const unsigned char*)lower, 40, hash);

  out43[0] = '0';
  out43[1] = 'x';
  for (int i = 0; i < 40; i++) {
    char c = lower[i];
    if (c >= 'a' && c <= 'f') {
      uint8_t nibble = (i % 2 == 0) ? ((hash[i / 2] >> 4) & 0x0F) : (hash[i / 2] & 0x0F);
      if (nibble >= 8) c = (char)(c - 'a' + 'A');
    }
    out43[2 + i] = c;
  }
  out43[42] = '\0';
}

// Formatea un entero big-endian (hasta 32 bytes) dividido por 10^decimals a string legible
static void formatBigUintDecimal(const uint8_t* be, size_t len, int decimals, char* out, size_t maxOut) {
  // Usar uint64_t si cabe en 64 bits (cubre hasta 18.4 ETH / 18.4 billones de USDC/USDT)
  size_t start = 0;
  while (start < len && be[start] == 0) start++;
  size_t effLen = len - start;
  if (effLen == 0) {
    snprintf(out, maxOut, "0");
    return;
  }
  if (effLen <= 8) {
    uint64_t val = 0;
    for (size_t i = start; i < len; i++) val = (val << 8) | be[i];
    uint64_t div = 1;
    for (int d = 0; d < decimals && d < 18; d++) div *= 10ULL;
    uint64_t whole = val / div;
    uint64_t frac = val % div;
    if (decimals == 0 || frac == 0) {
      snprintf(out, maxOut, "%llu", (unsigned long long)whole);
    } else {
      char fracBuf[24];
      snprintf(fracBuf, sizeof(fracBuf), "%0*llu", decimals, (unsigned long long)frac);
      // Recortar ceros finales y limitar a 6 decimales visibles
      int flen = strlen(fracBuf);
      if (flen > 6) { fracBuf[6] = '\0'; flen = 6; }
      while (flen > 2 && fracBuf[flen - 1] == '0') fracBuf[--flen] = '\0';
      snprintf(out, maxOut, "%llu.%s", (unsigned long long)whole, fracBuf);
    }
  } else {
    // Valores > 2^64 (ej. > 18.44 ETH en wei): dividir por 10^12 para mostrar en 10^-6 ETH
    // Aproximación segura por desplazamiento decimal en base 10
    uint8_t tmp[32];
    if (effLen > 32) effLen = 32;
    memcpy(tmp, be + start, effLen);
    char digits[80];
    int dpos = 0;
    while (dpos < 78) {
      uint32_t rem = 0;
      bool nonzero = false;
      for (size_t i = 0; i < effLen; i++) {
        uint32_t cur = (rem << 8) | tmp[i];
        tmp[i] = (uint8_t)(cur / 10);
        rem = cur % 10;
        if (tmp[i] != 0) nonzero = true;
      }
      digits[dpos++] = (char)('0' + rem);
      if (!nonzero) break;
    }
    // Invertir dígitos
    for (int i = 0; i < dpos / 2; i++) {
      char t = digits[i]; digits[i] = digits[dpos - 1 - i]; digits[dpos - 1 - i] = t;
    }
    digits[dpos] = '\0';
    if (dpos <= decimals) {
      snprintf(out, maxOut, "0.00...");
    } else {
      int intLen = dpos - decimals;
      int fracShow = (decimals > 4) ? 4 : decimals;
      snprintf(out, maxOut, "%.*s.%.*s", intLen, digits, fracShow, digits + intLen);
    }
  }
}

struct EvmTokenInfo {
  uint64_t chainId;
  const char* chainName;
  const char* symbol;
  uint8_t decimals;
  const char* contractHexLower; // 40 hex chars lowercase sin 0x
};

static const EvmTokenInfo KNOWN_EVM_TOKENS[] = {
  // Ethereum (1)
  { 1,     "ETH",  "USDC", 6,  "a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48" },
  { 1,     "ETH",  "USDT", 6,  "dac17f958d2ee523a2206206994597c13d831ec7" },
  // Arbitrum One (42161)
  { 42161, "ARB",  "USDC", 6,  "af88d065e77c8cc2239327c5edb3a432268e5831" },
  { 42161, "ARB",  "USDT", 6,  "fd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9" },
  // Polygon PoS (137)
  { 137,   "POL",  "USDC", 6,  "3c499c542cef5e3811e1192ce70d8cc03d5c3359" },
  { 137,   "POL",  "USDT", 6,  "c2132d05d31c914a87c6611c10748aeb04b58e8f" },
  // Base (8453)
  { 8453,  "BASE", "USDC", 6,  "833589fcd6edb6e08f4c7c32d4f71b54bda02913" },
  { 8453,  "BASE", "USDT", 6,  "fde4c96c8593536e31f229ea8f37b2ada2699bb2" },
  // Optimism (10)
  { 10,    "OP",   "USDC", 6,  "0b2c639c533813f4aa9d7837caf62653d097ff85" },
  { 10,    "OP",   "USDT", 6,  "94b008aa00579c1307b0ef2c499ad98a8ce58e58" },
  // BNB Smart Chain (56)
  { 56,    "BSC",  "USDC", 18, "8ac76a51cc950d9822d68b83fe1ad97b32cd580d" },
  { 56,    "BSC",  "USDT", 18, "55d398326f99059ff775485246999027b3197955" },
};

static const char* getEvmChainName(uint64_t chainId, const char** nativeSymOut) {
  switch (chainId) {
    case 1:     if (nativeSymOut) *nativeSymOut = "ETH"; return "ETH";
    case 42161: if (nativeSymOut) *nativeSymOut = "ETH"; return "ARB";
    case 137:   if (nativeSymOut) *nativeSymOut = "POL"; return "POL";
    case 8453:  if (nativeSymOut) *nativeSymOut = "ETH"; return "BASE";
    case 10:    if (nativeSymOut) *nativeSymOut = "ETH"; return "OP";
    case 56:    if (nativeSymOut) *nativeSymOut = "BNB"; return "BSC";
    default:    if (nativeSymOut) *nativeSymOut = "ETH"; return "EVM";
  }
}

struct ParsedEvmTx {
  bool valid;
  uint64_t chainId;
  char chainName[12];
  char assetSymbol[16];
  char amountStr[32];
  char destAddr[44];
  char maxFeeStr[24];
  bool isErc20;
};

static bool rlpReadItem(const uint8_t* buf, size_t len, size_t& pos,
                        const uint8_t*& outPtr, size_t& outLen, bool& isList) {
  if (pos >= len) return false;
  uint8_t b = buf[pos++];
  if (b <= 0x7f) {
    isList = false;
    outPtr = &buf[pos - 1];
    outLen = 1;
    return true;
  } else if (b <= 0xb7) {
    isList = false;
    outLen = b - 0x80;
    if (pos + outLen > len) return false;
    outPtr = &buf[pos];
    pos += outLen;
    return true;
  } else if (b <= 0xbf) {
    isList = false;
    size_t lenOfLen = b - 0xb7;
    if (pos + lenOfLen > len || lenOfLen > 4) return false;
    outLen = 0;
    for (size_t i = 0; i < lenOfLen; i++) outLen = (outLen << 8) | buf[pos++];
    if (pos + outLen > len) return false;
    outPtr = &buf[pos];
    pos += outLen;
    return true;
  } else if (b <= 0xf7) {
    isList = true;
    outLen = b - 0xc0;
    if (pos + outLen > len) return false;
    outPtr = &buf[pos];
    pos += outLen;
    return true;
  } else {
    isList = true;
    size_t lenOfLen = b - 0xf7;
    if (pos + lenOfLen > len || lenOfLen > 4) return false;
    outLen = 0;
    for (size_t i = 0; i < lenOfLen; i++) outLen = (outLen << 8) | buf[pos++];
    if (pos + outLen > len) return false;
    outPtr = &buf[pos];
    pos += outLen;
    return true;
  }
}

static uint64_t rlpToU64(const uint8_t* p, size_t n) {
  uint64_t v = 0;
  for (size_t i = 0; i < n && i < 8; i++) v = (v << 8) | p[i];
  return v;
}

// Parsea una transacción EVM Type-2 (EIP-1559) sin firmar:
// 0x02 || RLP([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList])
static bool parseEvmEip1559Unsigned(const uint8_t* raw, size_t rawLen,
                                    ParsedEvmTx& out, Keccak256Fn keccakFn) {
  memset(&out, 0, sizeof(out));
  if (rawLen < 10 || raw[0] != 0x02) return false;

  size_t pos = 1;
  const uint8_t* listPtr = nullptr;
  size_t listLen = 0;
  bool isList = false;
  if (!rlpReadItem(raw, rawLen, pos, listPtr, listLen, isList) || !isList || pos != rawLen) {
    return false;
  }

  size_t lpos = 0;
  const uint8_t* items[9];
  size_t itemLens[9];
  for (int i = 0; i < 9; i++) {
    bool itemList = false;
    if (!rlpReadItem(listPtr, listLen, lpos, items[i], itemLens[i], itemList)) return false;
    if (i < 8 && itemList) return false;
    if (i == 8 && !itemList) return false;
  }
  if (lpos != listLen) return false;

  out.chainId = rlpToU64(items[0], itemLens[0]);
  const char* nativeSym = "ETH";
  const char* cname = getEvmChainName(out.chainId, &nativeSym);
  strncpy(out.chainName, cname, sizeof(out.chainName) - 1);

  uint64_t maxFeeWei = rlpToU64(items[3], itemLens[3]);
  uint64_t gasLimit  = rlpToU64(items[4], itemLens[4]);
  // Calcular comisión máxima aproximada en moneda nativa (wei)
  // Evitar overflow en 64 bits
  uint64_t maxCostGwei = (maxFeeWei / 1000000000ULL) * gasLimit;
  if (maxCostGwei == 0 && maxFeeWei > 0) {
    snprintf(out.maxFeeStr, sizeof(out.maxFeeStr), "<0.0001 %s", nativeSym);
  } else {
    uint8_t feeBe[8];
    uint64_t feeWeiApprox = maxCostGwei * 1000000000ULL;
    for (int i = 7; i >= 0; i--) { feeBe[i] = (uint8_t)(feeWeiApprox & 0xFF); feeWeiApprox >>= 8; }
    char tmpAmt[24];
    formatBigUintDecimal(feeBe, 8, 18, tmpAmt, sizeof(tmpAmt));
    snprintf(out.maxFeeStr, sizeof(out.maxFeeStr), "%s %s", tmpAmt, nativeSym);
  }

  // Verificar campo "to" (20 bytes)
  if (itemLens[5] != 20) return false;
  const uint8_t* toAddr = items[5];
  const uint8_t* valPtr = items[6];
  size_t valLen = itemLens[6];
  const uint8_t* dataPtr = items[7];
  size_t dataLen = itemLens[7];

  if (dataLen == 0) {
    // Transferencia nativa (ETH / POL / BNB)
    out.isErc20 = false;
    strncpy(out.assetSymbol, nativeSym, sizeof(out.assetSymbol) - 1);
    formatBigUintDecimal(valPtr, valLen, 18, out.amountStr, sizeof(out.amountStr));
    formatEip55Address(toAddr, out.destAddr, keccakFn);
    out.valid = true;
    return true;
  }

  // Verificar ERC-20 transfer(address,uint256): selector 0xa9059cbb + 32B addr + 32B amount = 68 bytes
  if (dataLen == 68 &&
      dataPtr[0] == 0xa9 && dataPtr[1] == 0x05 && dataPtr[2] == 0x9c && dataPtr[3] == 0xbb) {
    // Asegurar que los primeros 12 bytes del argumento address sean cero
    for (int i = 4; i < 16; i++) {
      if (dataPtr[i] != 0) return false;
    }
    // Buscar contrato oficial USDC/USDT en KNOWN_EVM_TOKENS
    char contractLower[41];
    bytesToHex(toAddr, 20, contractLower);

    const EvmTokenInfo* found = nullptr;
    size_t numTokens = sizeof(KNOWN_EVM_TOKENS) / sizeof(KNOWN_EVM_TOKENS[0]);
    for (size_t i = 0; i < numTokens; i++) {
      if (KNOWN_EVM_TOKENS[i].chainId == out.chainId &&
          strcmp(KNOWN_EVM_TOKENS[i].contractHexLower, contractLower) == 0) {
        found = &KNOWN_EVM_TOKENS[i];
        break;
      }
    }

    out.isErc20 = true;
    if (found) {
      strncpy(out.assetSymbol, found->symbol, sizeof(out.assetSymbol) - 1);
      formatBigUintDecimal(dataPtr + 36, 32, found->decimals, out.amountStr, sizeof(out.amountStr));
    } else {
      // Contrato ERC-20 custom: mostrar dirección de contrato abreviada (anti blind-signing)
      snprintf(out.assetSymbol, sizeof(out.assetSymbol), "0x%.4s..%.4s", contractLower, contractLower + 36);
      formatBigUintDecimal(dataPtr + 36, 32, 18, out.amountStr, sizeof(out.amountStr));
    }
    formatEip55Address(dataPtr + 16, out.destAddr, keccakFn);
    out.valid = true;
    return true;
  }

  // Rechazar calldata desconocida / contratos arbitrarios (anti blind-signing)
  return false;
}

// ============================================================================
// 4. PARSER DE MENSAJES SOLANA (Legacy Message — SOL + SPL USDC / USDT)
// ============================================================================
struct ParsedSolTx {
  bool valid;
  bool isSplToken;
  char assetSymbol[16]; // "SOL", "USDC", "USDT", "SIVAR", o "Ab3x..9zQp"
  char amountStr[32];
  char destAddr[48];    // Base58
  uint8_t destAtaRaw[32];
  uint8_t mintRaw[32];
};

// Verifica criptográficamente (SHA-256 PDA) que expectedAta32 es el Associated Token Account
// de owner32 para mint32. Es matemáticamente imposible falsificar owner32 sin romper SHA-256.
static bool verifySolanaAtaOwner(
    const uint8_t owner32[32],
    const uint8_t mint32[32],
    uint8_t bump,
    const uint8_t expectedAta32[32]) {
  static const uint8_t TOKEN_PROG[32] = {
    0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac,
    0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9
  };
  static const uint8_t ATOKEN_PROG[32] = {
    0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83,
    0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59
  };
  static const char PDA_MARKER[] = "ProgramDerivedAddress"; // 21 bytes

  uint8_t buf[32 + 32 + 32 + 1 + 32 + 21];
  size_t off = 0;
  memcpy(buf + off, owner32, 32); off += 32;
  memcpy(buf + off, TOKEN_PROG, 32); off += 32;
  memcpy(buf + off, mint32, 32); off += 32;
  buf[off++] = bump;
  memcpy(buf + off, ATOKEN_PROG, 32); off += 32;
  memcpy(buf + off, PDA_MARKER, 21); off += 21;

  uint8_t hash[32];
  mbedtls_sha256(buf, off, hash, 0);
  return memcmp(hash, expectedAta32, 32) == 0;
}

// Fingerprint público de 8 caracteres hex (SHA-256 de "SIVAR_FP:" + zpub).
// No expone el zpub ni direcciones; permite a la app detectar si se conectó otro dispositivo.
static void computeWalletFingerprint(const char* zpub, char outHex[9]) {
  if (!zpub || !zpub[0]) {
    strcpy(outHex, "NONE");
    return;
  }
  const char* prefix = "SIVAR_FP:";
  size_t pLen = strlen(prefix);
  size_t zLen = strlen(zpub);
  uint8_t hash[32];
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, (const uint8_t*)prefix, pLen);
  mbedtls_sha256_update(&ctx, (const uint8_t*)zpub, zLen);
  mbedtls_sha256_finish(&ctx, hash);
  mbedtls_sha256_free(&ctx);
  snprintf(outHex, 9, "%02X%02X%02X%02X", hash[0], hash[1], hash[2], hash[3]);
}

static bool readShortVec(const uint8_t* buf, size_t len, size_t& pos, uint16_t& out) {
  uint16_t val = 0;
  int shift = 0;
  for (int i = 0; i < 3; i++) {
    if (pos >= len) return false;
    uint8_t b = buf[pos++];
    val |= (uint16_t)(b & 0x7F) << shift;
    if ((b & 0x80) == 0) {
      out = val;
      return true;
    }
    shift += 7;
  }
  return false;
}

static uint64_t readU64LE(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
  return v;
}

static uint32_t readU32LE(const uint8_t* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// Parsea mensaje serializado de Solana (Legacy format) para verificación humana en pantalla.
// Soporta:
//  - SystemProgram::Transfer (SOL nativo)
//  - SPL Token TransferChecked (instrucción 12, con verificación de mint USDC/USDT)
//  - SPL Token Transfer (instrucción 3)
//  - Instrucciones auxiliares permitidas: ComputeBudget y AssociatedTokenAccount Create
static bool parseSolanaMessage(const uint8_t* msg, size_t len, ParsedSolTx& out) {
  memset(&out, 0, sizeof(out));
  if (len < 40 || (msg[0] & 0x80) != 0) return false; // Solo Legacy message (bit 7 = 0)

  size_t pos = 0;
  uint8_t numReqSigs = msg[pos++];
  uint8_t numRoSigned = msg[pos++];
  uint8_t numRoUnsigned = msg[pos++];
  (void)numRoSigned; (void)numRoUnsigned;
  if (numReqSigs == 0) return false;

  uint16_t numKeys = 0;
  if (!readShortVec(msg, len, pos, numKeys) || numKeys == 0 || numKeys > 32) return false;
  if (pos + (size_t)numKeys * 32 + 32 > len) return false;

  const uint8_t* keys = msg + pos;
  pos += (size_t)numKeys * 32;
  pos += 32; // recentBlockhash (32 bytes)

  uint16_t numInstr = 0;
  if (!readShortVec(msg, len, pos, numInstr) || numInstr == 0 || numInstr > 8) return false;

  // IDs de programas conocidos (Base58)
  static const char* PROG_SYSTEM   = "11111111111111111111111111111111";
  static const char* PROG_TOKEN    = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
  static const char* PROG_ATA      = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
  static const char* PROG_BUDGET   = "ComputeBudget111111111111111111111111111111";
  static const char* MINT_USDC_SOL  = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  static const char* MINT_USDT_SOL  = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";
  static const char* MINT_SIVAR_SOL = "GQBAVqWNNWFx2QSKR33GC6DkjuphEApEGt7BHKugSNj5";

  bool foundTransfer = false;

  for (uint16_t ii = 0; ii < numInstr; ii++) {
    if (pos >= len) return false;
    uint8_t progIdx = msg[pos++];
    if (progIdx >= numKeys) return false;

    uint16_t numAccts = 0;
    if (!readShortVec(msg, len, pos, numAccts) || pos + numAccts > len) return false;
    const uint8_t* acctIdxs = msg + pos;
    pos += numAccts;

    uint16_t dataLen = 0;
    if (!readShortVec(msg, len, pos, dataLen) || pos + dataLen > len) return false;
    const uint8_t* idata = msg + pos;
    pos += dataLen;

    char progB58[48];
    encodeBase58(keys + (size_t)progIdx * 32, 32, progB58, sizeof(progB58));

    if (strcmp(progB58, PROG_BUDGET) == 0 || strcmp(progB58, PROG_ATA) == 0) {
      // Permitidas (ComputeBudget / Crear ATA destino al enviar USDC/USDT)
      continue;
    }

    if (strcmp(progB58, PROG_SYSTEM) == 0) {
      // SystemProgram::Transfer -> u32(2) + u64(lamports) = 12 bytes
      if (dataLen != 12 || readU32LE(idata) != 2 || numAccts < 2) return false;
      if (foundTransfer) return false; // Solo 1 transferencia por transacción
      uint8_t dstIdx = acctIdxs[1];
      if (dstIdx >= numKeys) return false;
      uint64_t lamports = readU64LE(idata + 4);
      uint8_t be[8];
      for (int i = 7; i >= 0; i--) { be[i] = (uint8_t)(lamports & 0xFF); lamports >>= 8; }
      strncpy(out.assetSymbol, "SOL", sizeof(out.assetSymbol) - 1);
      formatBigUintDecimal(be, 8, 9, out.amountStr, sizeof(out.amountStr));
      encodeBase58(keys + (size_t)dstIdx * 32, 32, out.destAddr, sizeof(out.destAddr));
      foundTransfer = true;
    } else if (strcmp(progB58, PROG_TOKEN) == 0) {
      if (foundTransfer) return false;
      if (dataLen == 10 && idata[0] == 12 && numAccts >= 4) {
        // SPL TransferChecked: [12, u64 amount, u8 decimals]; cuentas: [src, mint, dst, owner]
        uint8_t mintIdx = acctIdxs[1];
        uint8_t dstIdx  = acctIdxs[2];
        if (mintIdx >= numKeys || dstIdx >= numKeys) return false;
        char mintB58[48];
        encodeBase58(keys + (size_t)mintIdx * 32, 32, mintB58, sizeof(mintB58));
        if (strcmp(mintB58, MINT_USDC_SOL) == 0) strncpy(out.assetSymbol, "USDC", sizeof(out.assetSymbol) - 1);
        else if (strcmp(mintB58, MINT_USDT_SOL) == 0) strncpy(out.assetSymbol, "USDT", sizeof(out.assetSymbol) - 1);
        else if (strcmp(mintB58, MINT_SIVAR_SOL) == 0) strncpy(out.assetSymbol, "SIVAR", sizeof(out.assetSymbol) - 1);
        else {
          size_t mLen = strlen(mintB58);
          if (mLen >= 10) snprintf(out.assetSymbol, sizeof(out.assetSymbol), "%.4s..%.4s", mintB58, mintB58 + mLen - 4);
          else strncpy(out.assetSymbol, "SPL", sizeof(out.assetSymbol) - 1);
        }

        uint64_t amt = readU64LE(idata + 1);
        uint8_t dec = idata[9];
        uint8_t be[8];
        for (int i = 7; i >= 0; i--) { be[i] = (uint8_t)(amt & 0xFF); amt >>= 8; }
        formatBigUintDecimal(be, 8, dec, out.amountStr, sizeof(out.amountStr));
        memcpy(out.destAtaRaw, keys + (size_t)dstIdx * 32, 32);
        memcpy(out.mintRaw, keys + (size_t)mintIdx * 32, 32);
        out.isSplToken = true;
        encodeBase58(keys + (size_t)dstIdx * 32, 32, out.destAddr, sizeof(out.destAddr));
        foundTransfer = true;
      } else if (dataLen == 9 && idata[0] == 3 && numAccts >= 3) {
        // SPL Transfer: [3, u64 amount]; cuentas: [src, dst, owner]
        uint8_t dstIdx = acctIdxs[1];
        if (dstIdx >= numKeys) return false;
        uint64_t amt = readU64LE(idata + 1);
        uint8_t be[8];
        for (int i = 7; i >= 0; i--) { be[i] = (uint8_t)(amt & 0xFF); amt >>= 8; }
        strncpy(out.assetSymbol, "SPL", sizeof(out.assetSymbol) - 1);
        formatBigUintDecimal(be, 8, 6, out.amountStr, sizeof(out.amountStr));
        encodeBase58(keys + (size_t)dstIdx * 32, 32, out.destAddr, sizeof(out.destAddr));
        foundTransfer = true;
      } else {
        return false;
      }
    } else {
      // Rechazar cualquier programa desconocido (anti blind-signing)
      return false;
    }
  }

  if (pos != len || !foundTransfer) return false;
  out.valid = true;
  return true;
}

// ============================================================================
// 5. XRP LEDGER (XRPL): BASE58CHECK, PARSER CANONICO ANTI-BLIND-SIGNING + SHA512Half
//    Soporta exclusivamente:
//      - Payment en XRP nativo (drops) con DestinationTag opcional
//      - Payment en RLUSD oficial (issuer rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De)
//      - TrustSet exclusivo para activar linea RLUSD oficial
// ============================================================================
static size_t encodeXrpBase58Check(const uint8_t version, const uint8_t payload20[20], char* out, size_t maxOut) {
  static const char XRP_ALPH[] = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
  uint8_t raw[25];
  raw[0] = version;
  memcpy(raw + 1, payload20, 20);

  uint8_t h1[32], h2[32];
  mbedtls_sha256(raw, 21, h1, 0);
  mbedtls_sha256(h1, 32, h2, 0);
  memcpy(raw + 21, h2, 4);

  size_t zeros = 0;
  while (zeros < 25 && raw[zeros] == 0) zeros++;

  uint8_t buf[64] = {0};
  size_t size = 40;
  size_t length = 0;
  for (size_t i = zeros; i < 25; i++) {
    int carry = raw[i];
    size_t j = 0;
    for (int it = (int)size - 1; (carry != 0 || j < length) && it >= 0; it--, j++) {
      carry += 256 * buf[it];
      buf[it] = (uint8_t)(carry % 58);
      carry /= 58;
    }
    length = j;
  }

  size_t it = size - length;
  while (it < size && buf[it] == 0) it++;

  size_t outLen = zeros + (size - it);
  if (outLen + 1 > maxOut) return 0;

  size_t pos = 0;
  for (size_t i = 0; i < zeros; i++) out[pos++] = XRP_ALPH[0];
  for (; it < size; it++) out[pos++] = XRP_ALPH[buf[it]];
  out[pos] = '\0';
  return pos;
}

static uint32_t readU32BE(const uint8_t* p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t readU64BE(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
  return v;
}

static void formatXrpDrops(uint64_t drops, char* out, size_t maxOut, int maxFrac = 6) {
  uint64_t whole = drops / 1000000ULL;
  uint64_t frac = drops % 1000000ULL;
  if (frac == 0) {
    snprintf(out, maxOut, "%llu", (unsigned long long)whole);
    return;
  }
  char fbuf[8];
  snprintf(fbuf, sizeof(fbuf), "%06llu", (unsigned long long)frac);
  int flen = 6;
  if (maxFrac < flen) { fbuf[maxFrac] = '\0'; flen = maxFrac; }
  while (flen > 1 && fbuf[flen - 1] == '0') fbuf[--flen] = '\0';
  snprintf(out, maxOut, "%llu.%s", (unsigned long long)whole, fbuf);
}

static bool formatXrplIouPositive(const uint8_t be8[8], char* out, size_t maxOut) {
  uint64_t raw = readU64BE(be8);
  if ((raw & 0x8000000000000000ULL) == 0) return false; // Debe ser IOU bit 63 = 1
  if (raw == 0x8000000000000000ULL) return false;       // Rechazar monto 0
  if ((raw & 0x4000000000000000ULL) == 0) return false; // Debe ser positivo (bit 62 = 1)

  int exp = (int)((raw >> 54) & 0xFF) - 97;
  uint64_t mant = raw & 0x003FFFFFFFFFFFFFULL;
  if (mant < 1000000000000000ULL || mant > 9999999999999999ULL) return false;
  if (exp < -96 || exp > 80) return false;

  char mbuf[20];
  snprintf(mbuf, sizeof(mbuf), "%016llu", (unsigned long long)mant);
  int dotPos = 16 + exp;

  if (dotPos <= 0) {
    int leadZeros = -dotPos;
    if (leadZeros >= 6) {
      snprintf(out, maxOut, "<0.000001");
      return true;
    }
    char frac[10];
    int p = 0;
    for (int i = 0; i < leadZeros && p < 6; i++) frac[p++] = '0';
    for (int i = 0; i < 16 && p < 6; i++) frac[p++] = mbuf[i];
    frac[p] = '\0';
    while (p > 1 && frac[p - 1] == '0') frac[--p] = '\0';
    snprintf(out, maxOut, "0.%s", frac);
    return true;
  }

  if (dotPos >= 16) {
    int tailZeros = dotPos - 16;
    if (tailZeros > 12) {
      snprintf(out, maxOut, ">1e27");
      return true;
    }
    size_t pos = 0;
    for (int i = 0; i < 16 && pos + 1 < maxOut; i++) out[pos++] = mbuf[i];
    for (int i = 0; i < tailZeros && pos + 1 < maxOut; i++) out[pos++] = '0';
    out[pos] = '\0';
    return true;
  }

  char intPart[20];
  memcpy(intPart, mbuf, dotPos);
  intPart[dotPos] = '\0';

  char frac[10];
  int flen = 16 - dotPos;
  if (flen > 6) flen = 6;
  memcpy(frac, mbuf + dotPos, flen);
  frac[flen] = '\0';
  while (flen > 0 && frac[flen - 1] == '0') frac[--flen] = '\0';

  if (flen == 0) snprintf(out, maxOut, "%s", intPart);
  else snprintf(out, maxOut, "%s.%s", intPart, frac);
  return true;
}

struct ParsedXrpTx {
  bool valid;
  bool isTrustSet;
  bool isRlusd;
  bool hasDestTag;
  uint32_t destTag;
  uint16_t txType;
  char assetSymbol[12];
  char amountStr[36];
  char feeStr[24];
  char destAddr[42];
  uint8_t accountId[20];
  size_t signingPubKeyOffset;
};

static bool parseXrpTx(const uint8_t* raw, size_t rawLen, ParsedXrpTx& out) {
  memset(&out, 0, sizeof(out));
  if (!raw || rawLen < 40 || rawLen > 512) return false;

  // Emisor oficial RLUSD en XRPL: rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De
  static const uint8_t RLUSD_ISSUER[20] = {
    0xe5, 0xe9, 0x61, 0xc6, 0xa0, 0x25, 0xc9, 0x40, 0x4a, 0xa7,
    0xb6, 0x62, 0xdd, 0x1d, 0xf9, 0x75, 0xbe, 0x75, 0xd1, 0x3e
  };
  static const uint8_t RLUSD_CUR[20] = {
    'R', 'L', 'U', 'S', 'D', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
  };

  bool hasTxType = false, hasSeq = false, hasLastLedger = false, hasFee = false;
  bool hasAmount = false, hasLimit = false, hasAccount = false, hasDest = false;
  uint32_t flags = 0;
  uint32_t prevKey = 0;
  size_t pos = 0;

  while (pos < rawLen) {
    uint8_t b0 = raw[pos++];
    uint8_t tc = (b0 >> 4) & 0x0F;
    uint8_t fc = b0 & 0x0F;
    if (tc == 0) { if (pos >= rawLen) return false; tc = raw[pos++]; }
    if (fc == 0) { if (pos >= rawLen) return false; fc = raw[pos++]; }

    uint32_t fKey = ((uint32_t)tc << 8) | fc;
    if (fKey <= prevKey) return false; // Orden canónico estricto sin duplicados
    prevKey = fKey;

    if (tc == 1 && fc == 2) { // TransactionType (UInt16)
      if (pos + 2 > rawLen) return false;
      out.txType = ((uint16_t)raw[pos] << 8) | raw[pos + 1];
      pos += 2;
      if (out.txType != 0 && out.txType != 20) return false; // Solo Payment(0) o TrustSet(20)
      hasTxType = true;
    } else if (tc == 2 && fc == 2) { // Flags (UInt32)
      if (pos + 4 > rawLen) return false;
      flags = readU32BE(raw + pos);
      pos += 4;
    } else if (tc == 2 && fc == 4) { // Sequence (UInt32)
      if (pos + 4 > rawLen) return false;
      pos += 4;
      hasSeq = true;
    } else if (tc == 2 && fc == 14) { // DestinationTag (UInt32)
      if (pos + 4 > rawLen) return false;
      out.destTag = readU32BE(raw + pos);
      out.hasDestTag = true;
      pos += 4;
    } else if (tc == 2 && fc == 27) { // LastLedgerSequence (UInt32)
      if (pos + 4 > rawLen) return false;
      pos += 4;
      hasLastLedger = true;
    } else if (tc == 6 && fc == 1) { // Amount (XRP 8B o RLUSD IOU 48B)
      if (pos + 8 > rawLen) return false;
      if ((raw[pos] & 0x80) == 0) {
        // XRP drops
        if ((raw[pos] & 0x40) == 0) return false; // Debe ser positivo
        uint64_t drops = readU64BE(raw + pos) & 0x3FFFFFFFFFFFFFFFULL;
        if (drops == 0) return false;
        pos += 8;
        out.isRlusd = false;
        strncpy(out.assetSymbol, "XRP", sizeof(out.assetSymbol) - 1);
        formatXrpDrops(drops, out.amountStr, sizeof(out.amountStr), 6);
      } else {
        // IOU 48 bytes: debe ser estrictamente RLUSD oficial
        if (pos + 48 > rawLen) return false;
        if (!formatXrplIouPositive(raw + pos, out.amountStr, sizeof(out.amountStr))) return false;
        if (memcmp(raw + pos + 8, RLUSD_CUR, 20) != 0) return false;
        if (memcmp(raw + pos + 28, RLUSD_ISSUER, 20) != 0) return false;
        pos += 48;
        out.isRlusd = true;
        strncpy(out.assetSymbol, "RLUSD", sizeof(out.assetSymbol) - 1);
      }
      hasAmount = true;
    } else if (tc == 6 && fc == 3) { // LimitAmount (48B IOU, TrustSet RLUSD)
      if (pos + 48 > rawLen) return false;
      if (!formatXrplIouPositive(raw + pos, out.amountStr, sizeof(out.amountStr))) return false;
      if (memcmp(raw + pos + 8, RLUSD_CUR, 20) != 0) return false;
      if (memcmp(raw + pos + 28, RLUSD_ISSUER, 20) != 0) return false;
      pos += 48;
      hasLimit = true;
    } else if (tc == 6 && fc == 8) { // Fee (8B XRP drops)
      if (pos + 8 > rawLen) return false;
      if ((raw[pos] & 0x80) != 0 || (raw[pos] & 0x40) == 0) return false;
      uint64_t feeDrops = readU64BE(raw + pos) & 0x3FFFFFFFFFFFFFFFULL;
      if (feeDrops == 0 || feeDrops > 5000000ULL) return false; // Límite de seguridad: <= 5 XRP
      pos += 8;
      formatXrpDrops(feeDrops, out.feeStr, sizeof(out.feeStr), 6);
      hasFee = true;
    } else if (tc == 7 && fc == 3) { // SigningPubKey (VL 33 bytes secp256k1 comprimida)
      if (pos >= rawLen || raw[pos] != 33) return false;
      pos++;
      if (pos + 33 > rawLen) return false;
      out.signingPubKeyOffset = pos;
      pos += 33;
    } else if (tc == 8 && fc == 1) { // Account (VL 20 bytes)
      if (pos >= rawLen || raw[pos] != 20) return false;
      pos++;
      if (pos + 20 > rawLen) return false;
      memcpy(out.accountId, raw + pos, 20);
      pos += 20;
      hasAccount = true;
    } else if (tc == 8 && fc == 3) { // Destination (VL 20 bytes)
      if (pos >= rawLen || raw[pos] != 20) return false;
      pos++;
      if (pos + 20 > rawLen) return false;
      if (encodeXrpBase58Check(0x00, raw + pos, out.destAddr, sizeof(out.destAddr)) == 0) return false;
      pos += 20;
      hasDest = true;
    } else {
      return false; // Rechazar campos desconocidos / blind-signing
    }
  }

  if (pos != rawLen || !hasTxType || !hasSeq || !hasLastLedger || !hasFee || out.signingPubKeyOffset == 0 || !hasAccount) {
    return false;
  }

  if (out.txType == 0) {
    // Payment: sin LimitAmount, sin partial payment flag
    if (!hasAmount || !hasDest || hasLimit || flags != 0) return false;
    out.isTrustSet = false;
  } else {
    // TrustSet exclusivo para RLUSD oficial
    if (!hasLimit || hasAmount || hasDest || out.hasDestTag) return false;
    if (flags != 0 && flags != 0x00020000UL) return false; // Solo 0 o tfSetNoRipple
    out.isTrustSet = true;
    out.isRlusd = true;
    strncpy(out.assetSymbol, "RLUSD", sizeof(out.assetSymbol) - 1);
    encodeXrpBase58Check(0x00, RLUSD_ISSUER, out.destAddr, sizeof(out.destAddr));
  }

  out.valid = true;
  return true;
}

static void xrpSignDigest512Half(const uint8_t* rawTx, size_t rawLen, uint8_t out32[32]) {
  static const uint8_t STX_PREFIX[4] = { 0x53, 0x54, 0x58, 0x00 }; // "STX\0"
  uint8_t full64[64];
  mbedtls_sha512_context ctx;
  mbedtls_sha512_init(&ctx);
  mbedtls_sha512_starts(&ctx, 0);
  mbedtls_sha512_update(&ctx, STX_PREFIX, 4);
  mbedtls_sha512_update(&ctx, rawTx, rawLen);
  mbedtls_sha512_finish(&ctx, full64);
  mbedtls_sha512_free(&ctx);
  memcpy(out32, full64, 32);
  zeroize(full64, sizeof(full64));
}

} // namespace SivarMC

#endif // SIVAR_MULTICHAIN_H
