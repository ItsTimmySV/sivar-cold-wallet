#ifndef MBEDTLS_MD_H
#define MBEDTLS_MD_H
#include <stddef.h>
#include <stdint.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

typedef enum {
  MBEDTLS_MD_NONE = 0,
  MBEDTLS_MD_SHA256 = 1,
  MBEDTLS_MD_SHA512 = 2
} mbedtls_md_type_t;

typedef const EVP_MD mbedtls_md_info_t;

typedef struct {
  EVP_MAC* mac;
  EVP_MAC_CTX* ctx;
  const char* digestName;
} mbedtls_md_context_t;

static inline const mbedtls_md_info_t* mbedtls_md_info_from_type(mbedtls_md_type_t t) {
  if (t == MBEDTLS_MD_SHA512) return EVP_sha512();
  if (t == MBEDTLS_MD_SHA256) return EVP_sha256();
  return NULL;
}
static inline void mbedtls_md_init(mbedtls_md_context_t* c) {
  c->mac = NULL;
  c->ctx = NULL;
  c->digestName = "SHA512";
}
static inline int mbedtls_md_setup(mbedtls_md_context_t* c, const mbedtls_md_info_t* info, int hmac) {
  (void)hmac;
  c->digestName = (info == EVP_sha256()) ? "SHA256" : "SHA512";
  c->mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
  if (!c->mac) return -1;
  c->ctx = EVP_MAC_CTX_new(c->mac);
  return c->ctx ? 0 : -1;
}
static inline int mbedtls_md_hmac_starts(mbedtls_md_context_t* c, const unsigned char* key, size_t keylen) {
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_utf8_string("digest", (char*)c->digestName, 0);
  params[1] = OSSL_PARAM_construct_end();
  return EVP_MAC_init(c->ctx, key, keylen, params) == 1 ? 0 : -1;
}
static inline int mbedtls_md_hmac_update(mbedtls_md_context_t* c, const unsigned char* input, size_t ilen) {
  return EVP_MAC_update(c->ctx, input, ilen) == 1 ? 0 : -1;
}
static inline int mbedtls_md_hmac_finish(mbedtls_md_context_t* c, unsigned char* output) {
  size_t outLen = 0;
  return EVP_MAC_final(c->ctx, output, &outLen, 64) == 1 ? 0 : -1;
}
static inline void mbedtls_md_free(mbedtls_md_context_t* c) {
  if (c->ctx) { EVP_MAC_CTX_free(c->ctx); c->ctx = NULL; }
  if (c->mac) { EVP_MAC_free(c->mac); c->mac = NULL; }
}
#endif
