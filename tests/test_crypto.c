/* SHA-256 / HMAC-SHA256 against published vectors, CRC-32 check value, key derivation. */
#include <stdio.h>
#include <string.h>

#include "sha256.h"
#include "test_util.h"
#include "uds/crc32.h"
#include "uds/uds_key.h"

static void from_hex(const char *hex, uint8_t *out)
{
    for (uint32_t i = 0u; hex[2u * i] != '\0'; i++) {
        unsigned int v = 0u;
        (void)sscanf(&hex[2u * i], "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void test_sha256(void)
{
    static const uint8_t abc[3] = { 'a', 'b', 'c' };
    uint8_t expect[32];
    uint8_t d[32];
    uds_sha256_t ctx;

    from_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", expect);
    uds_sha256(abc, 3u, d);
    CHECK(memcmp(d, expect, 32u) == 0);

    uds_sha256_init(&ctx); /* same digest when fed byte by byte */
    for (uint32_t i = 0u; i < 3u; i++) {
        uds_sha256_update(&ctx, &abc[i], 1u);
    }
    uds_sha256_final(&ctx, d);
    CHECK(memcmp(d, expect, 32u) == 0);
}

/* RFC 4231 test cases 1, 2 and 6 (key longer than the block size) */
static void test_hmac_rfc4231(void)
{
    static const uint8_t msg2[28] = { 'w', 'h', 'a', 't', ' ', 'd', 'o', ' ', 'y', 'a', ' ', 'w', 'a', 'n',
                                      't', ' ', 'f', 'o', 'r', ' ', 'n', 'o', 't', 'h', 'i', 'n', 'g', '?' };
    static const uint8_t key2[4] = { 'J', 'e', 'f', 'e' };
    static const char msg6[] = "Test Using Larger Than Block-Size Key - Hash Key First";
    uint8_t key[131];
    uint8_t expect[32];
    uint8_t mac[32];

    (void)memset(key, 0x0B, 20u);
    from_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", expect);
    uds_hmac_sha256(key, 20u, (const uint8_t *)"Hi There", 8u, mac);
    CHECK(memcmp(mac, expect, 32u) == 0);

    from_hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", expect);
    uds_hmac_sha256(key2, 4u, msg2, 28u, mac);
    CHECK(memcmp(mac, expect, 32u) == 0);

    (void)memset(key, 0xAA, sizeof key);
    from_hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", expect);
    uds_hmac_sha256(key, 131u, (const uint8_t *)msg6, (uint32_t)(sizeof msg6 - 1u), mac);
    CHECK(memcmp(mac, expect, 32u) == 0);
}

static void test_crc32(void)
{
    static const uint8_t check[9] = { '1', '2', '3', '4', '5', '6', '7', '8', '9' };

    CHECK_EQ(uds_crc32(0u, check, 9u), 0xCBF43926u);
    CHECK_EQ(uds_crc32(uds_crc32(0u, check, 4u), &check[4], 5u), 0xCBF43926u);
    CHECK_EQ(uds_crc32(0u, check, 0u), 0u);
}

static void test_key_derivation(void)
{
    uint8_t secret[8] = { 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u };
    uint8_t seed[UDS_SEED_SIZE];
    uint8_t msg[UDS_SEED_SIZE + 1u];
    uint8_t mac[32];
    uint8_t k1[UDS_KEY_SIZE];
    uint8_t k2[UDS_KEY_SIZE];

    for (uint32_t i = 0u; i < UDS_SEED_SIZE; i++) {
        seed[i] = (uint8_t)(0xF0u + i);
        msg[i] = seed[i];
    }
    msg[UDS_SEED_SIZE] = 0x01u;
    uds_key_compute(secret, 8u, seed, 0x01u, k1);
    uds_hmac_sha256(secret, 8u, msg, (uint32_t)sizeof msg, mac);
    CHECK(memcmp(k1, mac, UDS_KEY_SIZE) == 0);
    uds_key_compute(secret, 8u, seed, 0x03u, k2); /* level is part of the message */
    CHECK(memcmp(k1, k2, UDS_KEY_SIZE) != 0);
    secret[0] ^= 1u;
    uds_key_compute(secret, 8u, seed, 0x01u, k2);
    CHECK(memcmp(k1, k2, UDS_KEY_SIZE) != 0);
}

int main(void)
{
    RUN(test_sha256);
    RUN(test_hmac_rfc4231);
    RUN(test_crc32);
    RUN(test_key_derivation);
    TEST_EXIT();
}
