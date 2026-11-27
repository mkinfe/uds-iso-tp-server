/**
 * @file    uds_key.h
 * @brief   Security access key derivation shared by the server and testers.
 *
 * key = first 16 bytes of HMAC-SHA256(secret, seed || level). Unlike the XOR/shift algorithms
 * often found in ECUs, the key cannot be computed from observed seed/key pairs without the secret.
 */
#ifndef UDS_KEY_H
#define UDS_KEY_H

#include <stdint.h>

#include "uds/uds_server.h"

#ifdef __cplusplus
extern "C" {
#endif

void uds_hmac_sha256(const uint8_t *key, uint32_t key_len, const uint8_t *msg, uint32_t msg_len, uint8_t mac[32]);

void uds_key_compute(const uint8_t *secret, uint16_t secret_len, const uint8_t seed[UDS_SEED_SIZE], uint8_t level,
                     uint8_t key[UDS_KEY_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* UDS_KEY_H */
