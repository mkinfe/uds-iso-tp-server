/*
 * Runs a libFuzzer target with seeded pseudo-random inputs, so the invariants are checked on every
 * build without clang/libFuzzer. Half of the inputs are mutations of the target's valid seed
 * input, which reaches the deep states (unlocked, download active) that random bytes rarely hit.
 *
 * Usage: fuzz_driver [iterations] [seed]
 *        fuzz_driver --write-seed <file>     writes the seed input as a libFuzzer corpus file
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sim.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
size_t fuzz_seed_input(uint8_t *buf, size_t max);

#define MAX_INPUT 1024u

/* bytes that are meaningful to UDS / ISO-TP */
static const uint8_t dictionary[] = {
    0x00u, 0x01u, 0x02u, 0x03u, 0x10u, 0x11u, 0x21u, 0x22u, 0x27u, 0x2Eu, 0x30u, 0x31u,
    0x32u, 0x34u, 0x36u, 0x37u, 0x3Eu, 0x44u, 0x80u, 0x90u, 0xF1u, 0xFFu,
};

static uint8_t seed_input[MAX_INPUT];
static uint8_t input[MAX_INPUT];

static uint8_t random_byte(uint32_t *rng)
{
    const uint32_t r = sim_rand(rng);

    return ((r & 3u) == 0u) ? (uint8_t)(r >> 24u) : dictionary[(r >> 8u) % (uint32_t)sizeof dictionary];
}

static size_t mutate(uint32_t *rng, size_t seed_len)
{
    const uint32_t edits = 1u + (sim_rand(rng) % 4u);
    size_t size = seed_len;

    (void)memcpy(input, seed_input, seed_len);
    for (uint32_t e = 0u; (e < edits) && (size > 0u); e++) {
        const size_t at = sim_rand(rng) % size;
        switch (sim_rand(rng) % 4u) {
        case 0u:
            input[at] = random_byte(rng);
            break;
        case 1u:
            input[at] ^= (uint8_t)(1u << (sim_rand(rng) % 8u));
            break;
        case 2u:
            size = at; /* truncate */
            break;
        default:
            if (size < MAX_INPUT) { /* insert */
                (void)memmove(&input[at + 1u], &input[at], size - at);
                input[at] = random_byte(rng);
                size++;
            }
            break;
        }
    }
    return size;
}

static int write_seed(const char *path, size_t len)
{
    FILE *f = fopen(path, "wb");

    if ((f == NULL) || (fwrite(seed_input, 1u, len, f) != len)) {
        perror(path);
        return 1;
    }
    return (fclose(f) == 0) ? 0 : 1;
}

int main(int argc, char **argv)
{
    const size_t seed_len = fuzz_seed_input(seed_input, sizeof seed_input);
    unsigned long iterations = 20000ul;
    uint32_t rng = 0x12345678u;

    if ((argc == 3) && (strcmp(argv[1], "--write-seed") == 0)) {
        return write_seed(argv[2], seed_len);
    }
    if (argc > 1) {
        iterations = strtoul(argv[1], NULL, 0);
    }
    if (argc > 2) {
        rng = (uint32_t)strtoul(argv[2], NULL, 0);
    }
    (void)LLVMFuzzerTestOneInput(seed_input, seed_len);
    for (unsigned long it = 0ul; it < iterations; it++) {
        size_t size;

        if ((it % 2ul) == 0ul) {
            size = mutate(&rng, seed_len);
        }
        else {
            size = sim_rand(&rng) % MAX_INPUT;
            for (size_t i = 0u; i < size; i++) {
                input[i] = random_byte(&rng);
            }
        }
        (void)LLVMFuzzerTestOneInput(input, size);
    }
    printf("%lu inputs, no invariant violated\n", iterations);
    return 0;
}
