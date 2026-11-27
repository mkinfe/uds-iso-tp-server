/*
 * Tester-side key calculator: prints the SecurityAccess key for a seed.
 * Usage: uds_keycalc <secret-hex> <seed-hex> [level]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "uds/uds_key.h"

#define MAX_SECRET 128u

static int parse_hex(const char *s, uint8_t *out, size_t max)
{
    const size_t n = strlen(s);

    if (((n % 2u) != 0u) || ((n / 2u) > max)) {
        return -1;
    }
    for (size_t i = 0u; i < (n / 2u); i++) {
        unsigned int v = 0u;
        if (sscanf(&s[2u * i], "%2x", &v) != 1) {
            return -1;
        }
        out[i] = (uint8_t)v;
    }
    return (int)(n / 2u);
}

int main(int argc, char **argv)
{
    uint8_t secret[MAX_SECRET];
    uint8_t seed[UDS_SEED_SIZE];
    uint8_t key[UDS_KEY_SIZE];
    unsigned long level = UDS_SECURITY_LEVEL;
    int secret_len;

    if ((argc < 3) || (argc > 4)) {
        (void)fprintf(stderr, "usage: %s <secret-hex> <seed-hex> [level]\n", argv[0]);
        return 2;
    }
    secret_len = parse_hex(argv[1], secret, sizeof secret);
    if ((secret_len <= 0) || (parse_hex(argv[2], seed, sizeof seed) != (int)UDS_SEED_SIZE)) {
        (void)fprintf(stderr, "secret: 1-%u bytes, seed: %u bytes, both hex\n", MAX_SECRET, UDS_SEED_SIZE);
        return 2;
    }
    if (argc == 4) {
        level = strtoul(argv[3], NULL, 0);
        if ((level == 0ul) || (level > 0x7Dul) || ((level % 2ul) == 0ul)) {
            (void)fprintf(stderr, "level: odd value 0x01-0x7D\n");
            return 2;
        }
    }
    uds_key_compute(secret, (uint16_t)secret_len, seed, (uint8_t)level, key);
    for (uint32_t i = 0u; i < UDS_KEY_SIZE; i++) {
        printf("%02x", key[i]);
    }
    printf("\n");
    return 0;
}
