#ifndef MBEDTLS_PLATFORM_UTIL_H
#define MBEDTLS_PLATFORM_UTIL_H
#include <stddef.h>
#include <openssl/crypto.h>

static inline void mbedtls_platform_zeroize(void* buf, size_t len) {
  if (buf && len) OPENSSL_cleanse(buf, len);
}
#endif
