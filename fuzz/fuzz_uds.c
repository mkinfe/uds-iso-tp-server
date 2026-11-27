/*
 * Fuzz target: UDS server. The input is a sequence of requests [ctl, len, bytes...]:
 *   ctl bit 0      functional addressing
 *   ctl bits 1-4   time advance before the request, 0..1500 ms in 100 ms steps
 *   ctl bit 5/6    long request (len + 256 / full length byte)
 *   ctl 0xFF       a legitimate tester sends the correct key for the current seed
 * Invariants (abort on violation): well-formed responses, no secured operation succeeds while
 * locked, no flash byte is programmed twice, the server state stays consistent.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sim.h"
#include "uds/crc32.h"
#include "uds/uds_key.h"
#include "uds/uds_server.h"

#define FUZZ_ASSERT(c)                                                       \
    do {                                                                     \
        if (!(c)) {                                                          \
            (void)fprintf(stderr, "fuzz_uds: invariant failed: %s\n", #c); \
            abort();                                                         \
        }                                                                    \
    } while (0)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
size_t fuzz_seed_input(uint8_t *buf, size_t max);
static sim_hw_t hw;
static uds_server_t srv;
static uint8_t resp[600];

static size_t add_request(uint8_t *buf, size_t pos, size_t max, uint8_t ctl, const uint8_t *req, uint8_t len)
{
    if ((pos + 2u + len) > max) {
        return pos;
    }
    buf[pos] = ctl;
    buf[pos + 1u] = len;
    if (len != 0u) {
        (void)memcpy(&buf[pos + 2u], req, len);
    }
    return pos + 2u + len;
}

/* A complete, valid flashing session: the starting point for mutations and the libFuzzer corpus.
 * It includes a VIN write while locked (rejected) and a repeated TransferData block (retry). */
size_t fuzz_seed_input(uint8_t *buf, size_t max)
{
    static const uint8_t extended[] = { 0x10u, 0x03u };
    static const uint8_t write_vin[] = { 0x2Eu, 0xF1u, 0x90u, 'X', 'X', 'X', 'X', 'X', 'X', 'X', 'X', 'X',
                                         'X', 'X', 'X', 'X', 'X', 'X', 'X', 'X' };
    static const uint8_t programming[] = { 0x10u, 0x02u };
    static const uint8_t seed[] = { 0x27u, 0x01u };
    static const uint8_t erase[] = { 0x31u, 0x01u, 0xFFu, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u };
    static const uint8_t download[] = { 0x34u, 0x00u, 0x44u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x80u };
    static const uint8_t exit_req[] = { 0x37u };
    static const uint8_t reset[] = { 0x11u, 0x01u };
    uint8_t image[128];
    uint8_t transfer[2u + 64u] = { 0x36u, 0x01u };
    uint8_t check[8] = { 0x31u, 0x01u, 0x02u, 0x02u };
    uint32_t crc;
    size_t pos = 0u;

    for (uint32_t i = 0u; i < sizeof image; i++) {
        image[i] = (uint8_t)(i * 3u);
    }
    crc = uds_crc32(0u, image, sizeof image);
    check[4] = (uint8_t)(crc >> 24u);
    check[5] = (uint8_t)(crc >> 16u);
    check[6] = (uint8_t)(crc >> 8u);
    check[7] = (uint8_t)crc;
    pos = add_request(buf, pos, max, 0x00u, extended, sizeof extended);
    pos = add_request(buf, pos, max, 0x00u, write_vin, sizeof write_vin);
    pos = add_request(buf, pos, max, 0x00u, programming, sizeof programming);
    pos = add_request(buf, pos, max, 0x00u, seed, sizeof seed);
    pos = add_request(buf, pos, max, 0xFFu, NULL, 0u); /* tester answers with the correct key */
    pos = add_request(buf, pos, max, 0x00u, erase, sizeof erase);
    pos = add_request(buf, pos, max, 0x00u, download, sizeof download);
    (void)memcpy(&transfer[2], image, 64u);
    pos = add_request(buf, pos, max, 0x40u, transfer, sizeof transfer);
    pos = add_request(buf, pos, max, 0x40u, transfer, sizeof transfer);
    transfer[1] = 0x02u;
    (void)memcpy(&transfer[2], &image[64], 64u);
    pos = add_request(buf, pos, max, 0x40u, transfer, sizeof transfer);
    pos = add_request(buf, pos, max, 0x00u, exit_req, sizeof exit_req);
    pos = add_request(buf, pos, max, 0x00u, check, sizeof check);
    return add_request(buf, pos, max, 0x00u, reset, sizeof reset);
}

static void check_response(const uint8_t *req, uint16_t len, uint16_t r, bool was_unlocked, bool was_downloading,
                           const uint8_t *vin_before, uint32_t erases_before)
{
    FUZZ_ASSERT(r <= sizeof resp);
    FUZZ_ASSERT((len != 0u) || (r == 0u));
    if (r != 0u) {
        if (resp[0] == UDS_NEGATIVE_RESPONSE) {
            FUZZ_ASSERT((r == 3u) && (resp[1] == req[0]) && (resp[2] != 0u));
        }
        else {
            FUZZ_ASSERT(resp[0] == (uint8_t)(req[0] + UDS_POSITIVE_OFFSET));
        }
    }
    if (!was_unlocked) {
        FUZZ_ASSERT(hw.erase_count == erases_before);
        FUZZ_ASSERT(memcmp(vin_before, hw.did_vin, sizeof hw.did_vin) == 0);
        FUZZ_ASSERT(!((r != 0u) && (resp[0] == 0x74u)));
        FUZZ_ASSERT(!srv.download_active || was_downloading);
    }
    FUZZ_ASSERT(hw.violations == 0u);
    FUZZ_ASSERT((srv.session >= UDS_SESSION_DEFAULT) && (srv.session <= UDS_SESSION_EXTENDED));
    FUZZ_ASSERT(!srv.download_active || srv.unlocked);
    FUZZ_ASSERT(!srv.download_active || (srv.session == UDS_SESSION_PROGRAMMING));
    FUZZ_ASSERT(srv.dl_done <= srv.dl_size);
    FUZZ_ASSERT(srv.failed_attempts <= srv.cfg.max_attempts);
}

static void send_correct_key(uint32_t now)
{
    uint8_t req[2u + UDS_KEY_SIZE] = { 0x27u, 0x02u };

    if (srv.seed_valid) {
        uds_key_compute(sim_secret, SIM_SECRET_LEN, srv.seed, UDS_SECURITY_LEVEL, &req[2]);
        (void)uds_server_process(&srv, req, (uint16_t)sizeof req, false, now, resp, (uint16_t)sizeof resp);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uds_config_t cfg;
    uint32_t now = SIM_SEC_DELAY;
    size_t pos = 0u;

    sim_hw_init(&hw, 1u);
    sim_hw_config(&hw, &cfg);
    if (!uds_server_init(&srv, &cfg, 0u)) {
        abort();
    }
    while ((pos + 2u) <= size) {
        const uint8_t ctl = data[pos];
        uint8_t vin[sizeof hw.did_vin];
        size_t len = data[pos + 1u];
        bool was_unlocked;
        bool was_downloading;
        uint32_t erases;
        uint16_t r;

        pos += 2u;
        now += 100u * (((uint32_t)ctl >> 1u) & 0x0Fu);
        if (ctl == 0xFFu) {
            send_correct_key(now);
            continue;
        }
        if ((ctl & 0x40u) == 0u) {
            len &= 0x1Fu;
        }
        if ((ctl & 0x20u) != 0u) {
            len += 256u;
        }
        if (len > (size - pos)) {
            len = size - pos;
        }
        (void)memcpy(vin, hw.did_vin, sizeof vin);
        was_unlocked = srv.unlocked;
        was_downloading = srv.download_active;
        erases = hw.erase_count;
        r = uds_server_process(&srv, &data[pos], (uint16_t)len, (ctl & 1u) != 0u, now, resp, (uint16_t)sizeof resp);
        check_response(&data[pos], (uint16_t)len, r, was_unlocked, was_downloading, vin, erases);
        uds_server_poll(&srv, now);
        pos += len;
    }
    return 0;
}
