/**
 * @file    sha256.h
 * @brief   SHA-256 (FIPS 180-4), streaming interface, no dynamic memory.
 */
#ifndef UDS_SHA256_H
#define UDS_SHA256_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UDS_SHA256_SIZE 32u

typedef struct {
    uint32_t state[8];
    uint64_t total_len; /**< Bytes hashed so far. */
    uint8_t block[64];
    uint32_t block_len;
} uds_sha256_t;

void uds_sha256_init(uds_sha256_t *ctx);
void uds_sha256_update(uds_sha256_t *ctx, const uint8_t *data, uint32_t len);
void uds_sha256_final(uds_sha256_t *ctx, uint8_t digest[UDS_SHA256_SIZE]);

/** One-shot helper. */
void uds_sha256(const uint8_t *data, uint32_t len, uint8_t digest[UDS_SHA256_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* UDS_SHA256_H */
