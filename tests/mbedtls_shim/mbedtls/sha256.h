#ifndef MBEDTLS_SHA256_H
#define MBEDTLS_SHA256_H
#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

typedef struct {
  EVP_MD_CTX* ctx;
} mbedtls_sha256_context;

static inline void mbedtls_sha256_init(mbedtls_sha256_context* c) {
  c->ctx = EVP_MD_CTX_new();
}
static inline int mbedtls_sha256_starts(mbedtls_sha256_context* c, int is224) {
  return EVP_DigestInit_ex(c->ctx, is224 ? EVP_sha224() : EVP_sha256(), NULL) == 1 ? 0 : -1;
}
static inline int mbedtls_sha256_update(mbedtls_sha256_context* c, const unsigned char* input, size_t ilen) {
  return EVP_DigestUpdate(c->ctx, input, ilen) == 1 ? 0 : -1;
}
static inline int mbedtls_sha256_finish(mbedtls_sha256_context* c, unsigned char output[32]) {
  unsigned int outLen = 0;
  return EVP_DigestFinal_ex(c->ctx, output, &outLen) == 1 ? 0 : -1;
}
static inline void mbedtls_sha256_free(mbedtls_sha256_context* c) {
  if (c && c->ctx) { EVP_MD_CTX_free(c->ctx); c->ctx = NULL; }
}
static inline int mbedtls_sha256(const unsigned char* input, size_t ilen, unsigned char output[32], int is224) {
  mbedtls_sha256_context c;
  mbedtls_sha256_init(&c);
  int r = mbedtls_sha256_starts(&c, is224);
  if (r == 0) r = mbedtls_sha256_update(&c, input, ilen);
  if (r == 0) r = mbedtls_sha256_finish(&c, output);
  mbedtls_sha256_free(&c);
  return r;
}
#endif
