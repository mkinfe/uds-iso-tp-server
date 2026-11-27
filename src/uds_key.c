#include "uds/uds_key.h"

#include <string.h>

#include "sha256.h"

#define HMAC_BLOCK 64u

void uds_hmac_sha256(const uint8_t *key, uint32_t key_len, const uint8_t *msg, uint32_t msg_len, uint8_t mac[32])
{
    uint8_t k[HMAC_BLOCK];
    uint8_t pad[HMAC_BLOCK];
    uint8_t inner[UDS_SHA256_SIZE];
    uds_sha256_t ctx;

    (void)memset(k, 0, sizeof k);
    if (key_len > HMAC_BLOCK) {
        uds_sha256(key, key_len, k);
    }
    else {
        (void)memcpy(k, key, key_len);
    }
    for (uint32_t i = 0u; i < HMAC_BLOCK; i++) {
        pad[i] = (uint8_t)(k[i] ^ 0x36u);
    }
    uds_sha256_init(&ctx);
    uds_sha256_update(&ctx, pad, HMAC_BLOCK);
    uds_sha256_update(&ctx, msg, msg_len);
    uds_sha256_final(&ctx, inner);
    for (uint32_t i = 0u; i < HMAC_BLOCK; i++) {
        pad[i] = (uint8_t)(k[i] ^ 0x5Cu);
    }
    uds_sha256_init(&ctx);
    uds_sha256_update(&ctx, pad, HMAC_BLOCK);
    uds_sha256_update(&ctx, inner, UDS_SHA256_SIZE);
    uds_sha256_final(&ctx, mac);
    (void)memset(k, 0, sizeof k);
}

void uds_key_compute(const uint8_t *secret, uint16_t secret_len, const uint8_t seed[UDS_SEED_SIZE], uint8_t level,
                     uint8_t key[UDS_KEY_SIZE])
{
    uint8_t msg[UDS_SEED_SIZE + 1u];
    uint8_t mac[32];

    (void)memcpy(msg, seed, UDS_SEED_SIZE);
    msg[UDS_SEED_SIZE] = level;
    uds_hmac_sha256(secret, secret_len, msg, (uint32_t)sizeof msg, mac);
    (void)memcpy(key, mac, UDS_KEY_SIZE);
    (void)memset(mac, 0, sizeof mac);
}
