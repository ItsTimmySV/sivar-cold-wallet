#ifndef MBEDTLS_SHA512_H
#define MBEDTLS_SHA512_H
#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

typedef struct {
  EVP_MD_CTX* ctx;
} mbedtls_sha512_context;

static inline void mbedtls_sha512_init(mbedtls_sha512_context* c) {
  c->ctx = EVP_MD_CTX_new();
}
static inline int mbedtls_sha512_starts(mbedtls_sha512_context* c, int is384) {
  return EVP_DigestInit_ex(c->ctx, is384 ? EVP_sha384() : EVP_sha512(), NULL) == 1 ? 0 : -1;
}
static inline int mbedtls_sha512_update(mbedtls_sha512_context* c, const unsigned char* input, size_t ilen) {
  return EVP_DigestUpdate(c->ctx, input, ilen) == 1 ? 0 : -1;
}
static inline int mbedtls_sha512_finish(mbedtls_sha512_context* c, unsigned char output[64]) {
  unsigned int outLen = 0;
  return EVP_DigestFinal_ex(c->ctx, output, &outLen) == 1 ? 0 : -1;
}
static inline void mbedtls_sha512_free(mbedtls_sha512_context* c) {
  if (c && c->ctx) { EVP_MD_CTX_free(c->ctx); c->ctx = NULL; }
}
static inline int mbedtls_sha512(const unsigned char* input, size_t ilen, unsigned char output[64], int is384) {
  mbedtls_sha512_context c;
  mbedtls_sha512_init(&c);
  int r = mbedtls_sha512_starts(&c, is384);
  if (r == 0) r = mbedtls_sha512_update(&c, input, ilen);
  if (r == 0) r = mbedtls_sha512_finish(&c, output);
  mbedtls_sha512_free(&c);
  return r;
}
#endif
