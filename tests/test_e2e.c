/* End-to-end: a tester programs the ECU over simulated CAN, including lost frames and timeouts. */
#include <string.h>

#include "sim.h"
#include "test_util.h"
#include "uds/crc32.h"
#include "uds/uds_key.h"

#define IMAGE_SIZE   3000u
#define WAIT_MS      1500u /* longer than N_Cr, so a broken transfer is over before the retry */
#define MAX_TRIES    10u

static sim_t sim;
static uint8_t image[IMAGE_SIZE];
static uint8_t resp[ISOTP_MAX_MESSAGE];
static uint16_t rlen;
static uint32_t retries;

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24u);
    p[1] = (uint8_t)(v >> 16u);
    p[2] = (uint8_t)(v >> 8u);
    p[3] = (uint8_t)v;
}

static void setup(uint32_t seed)
{
    CHECK(sim_init(&sim, seed));
    for (uint32_t i = 0u; i < IMAGE_SIZE; i++) {
        image[i] = (uint8_t)(sim_rand(&seed) >> 24u);
    }
    retries = 0u;
    sim_run(&sim, SIM_SEC_DELAY);
}

static uint16_t request(const uint8_t *req, uint16_t len)
{
    rlen = sim_request(&sim, req, len, resp, (uint16_t)sizeof resp, WAIT_MS);
    return rlen;
}

/* TransferData is safe to repeat: the server acknowledges a repeated block without writing it */
static uint16_t request_retry(const uint8_t *req, uint16_t len)
{
    for (uint32_t i = 0u; i < MAX_TRIES; i++) {
        if (request(req, len) != 0u) {
            return rlen;
        }
        retries++;
    }
    return 0u;
}

#define REQ(...) request((const uint8_t[]){ __VA_ARGS__ }, (uint16_t)sizeof((const uint8_t[]){ __VA_ARGS__ }))

static bool positive(uint8_t sid)
{
    return (rlen > 0u) && (resp[0] == (uint8_t)(sid + UDS_POSITIVE_OFFSET));
}

static bool unlock(void)
{
    uint8_t key_req[2u + UDS_KEY_SIZE] = { 0x27u, 0x02u };

    REQ(0x27u, 0x01u);
    if ((rlen != (2u + UDS_SEED_SIZE)) || !positive(0x27u)) {
        return false;
    }
    uds_key_compute(sim_secret, SIM_SECRET_LEN, &resp[2], UDS_SECURITY_LEVEL, &key_req[2]);
    (void)request(key_req, (uint16_t)sizeof key_req);
    return positive(0x27u);
}

static bool prepare_download(uint32_t len)
{
    uint8_t erase[12] = { 0x31u, 0x01u, 0xFFu, 0x00u };
    uint8_t dl[11] = { 0x34u, 0x00u, 0x44u };

    REQ(0x10u, 0x03u);
    REQ(0x10u, 0x02u);
    if (!positive(0x10u) || !unlock()) {
        return false;
    }
    put32(&erase[4], SIM_FLASH_BASE);
    put32(&erase[8], (len + 0xFFFu) & ~0xFFFu);
    (void)request(erase, 12u);
    if (!positive(0x31u)) {
        return false;
    }
    put32(&dl[3], SIM_FLASH_BASE);
    put32(&dl[7], len);
    (void)request(dl, 11u);
    return positive(0x34u);
}

static bool transfer_all(void)
{
    uint8_t req[2u + UDS_MAX_BLOCK_DATA];
    uint8_t bsc = 1u;

    for (uint32_t off = 0u; off < IMAGE_SIZE; off += UDS_MAX_BLOCK_DATA) {
        const uint32_t n = ((IMAGE_SIZE - off) < UDS_MAX_BLOCK_DATA) ? (IMAGE_SIZE - off) : UDS_MAX_BLOCK_DATA;
        req[0] = 0x36u;
        req[1] = bsc;
        (void)memcpy(&req[2], &image[off], n);
        (void)request_retry(req, (uint16_t)(n + 2u));
        if (!positive(0x36u) || (resp[1] != bsc)) {
            return false;
        }
        bsc = (uint8_t)(bsc + 1u);
    }
    return true;
}

static bool finish_download(void)
{
    uint8_t check[8] = { 0x31u, 0x01u, 0x02u, 0x02u };

    REQ(0x37u);
    if (!positive(0x37u)) {
        return false;
    }
    put32(&check[4], uds_crc32(0u, image, IMAGE_SIZE));
    (void)request(check, 8u);
    return positive(0x31u) && (rlen == 5u) && (resp[4] == 0x00u);
}

static void test_program_image(void)
{
    setup(1u);
    CHECK(prepare_download(IMAGE_SIZE));
    CHECK(transfer_all());
    CHECK(finish_download());
    CHECK(memcmp(sim.hw.mem, image, IMAGE_SIZE) == 0);
    CHECK_EQ(sim.hw.violations, 0u);
    CHECK_EQ(retries, 0u);

    REQ(0x11u, 0x01u);
    CHECK(positive(0x11u));
    sim_run(&sim, 2u);
    CHECK_EQ(sim.resets, 1u);
    CHECK_EQ(sim.node.server.session, UDS_SESSION_DEFAULT);
    REQ(0x10u, 0x03u);
    REQ(0x27u, 0x01u);
    CHECK(rlen == 3u && resp[2] == UDS_NRC_TIME_DELAY_NOT_EXPIRED); /* start-up delay after reset */
    CHECK(memcmp(sim.hw.mem, image, IMAGE_SIZE) == 0);
}

static void test_frame_format(void)
{
    setup(2u);
    REQ(0x22u, 0xF1u, 0x90u, 0xF1u, 0x8Cu); /* 32-byte response: FF + CFs with tester BS 4 */
    CHECK_EQ(rlen, 1u + 19u + 12u);
    CHECK(memcmp(&resp[3], sim.hw.did_vin, 17u) == 0);
    REQ(0x3Eu, 0x00u);
    CHECK(positive(0x3Eu));
    for (uint32_t i = 0u; i < sim.bus.log_count; i++) {
        const sim_frame_t *f = &sim.bus.log[i];
        if ((f->id == UDS_NODE_TX_ID) && ((f->data[0] >> 4u) == 0u)) {
            for (uint32_t k = 1u + (f->data[0] & 0x0Fu); k < ISOTP_CAN_DL; k++) {
                CHECK_EQ(f->data[k], 0xCCu);
            }
        }
    }
    CHECK_EQ(sim.node.link.tx_errors + sim.node.link.rx_errors, 0u);
}

static void test_functional_tester_present(void)
{
    setup(3u);
    REQ(0x10u, 0x03u);
    for (uint32_t i = 0u; i < 6u; i++) {
        CHECK_EQ(sim_functional(&sim, (const uint8_t[]){ 0x3Eu, 0x80u }, 2u, resp, 8u, 2000u), 0u);
    }
    CHECK_EQ(sim.node.server.session, UDS_SESSION_EXTENDED); /* 12 s alive on functional 3E 80 */
    CHECK_EQ(sim_functional(&sim, (const uint8_t[]){ 0x3Eu, 0x00u }, 2u, resp, 8u, 100u), 2u);
    CHECK_EQ(resp[0], 0x7Eu);
    CHECK_EQ(sim_functional(&sim, (const uint8_t[]){ 0x22u, 0xF1u, 0x90u }, 3u, resp, 64u, 100u), 20u);
    CHECK_EQ(sim_functional(&sim, (const uint8_t[]){ 0x22u, 0x12u, 0x34u }, 3u, resp, 64u, 100u), 0u);
    sim_run(&sim, SIM_S3_MS);
    CHECK_EQ(sim.node.server.session, UDS_SESSION_DEFAULT);
    REQ(0x34u, 0x00u, 0x44u, 0u, 1u, 0u, 0u, 0u, 0u, 0u, 16u);
    CHECK(rlen == 3u && resp[2] == UDS_NRC_SERVICE_NOT_SUPPORTED_IN_SESSION);
}

static void test_lost_consecutive_frame(void)
{
    setup(4u);
    CHECK(prepare_download(IMAGE_SIZE));
    sim_bus_drop_nth(&sim.bus, UDS_NODE_PHYS_RX_ID, 3u); /* second CF of the first block */
    CHECK(transfer_all());
    CHECK(finish_download());
    CHECK_EQ(retries, 1u);
    CHECK_EQ(sim.node.link.last_rx_result, ISOTP_RESULT_NONE);
    CHECK_EQ(sim.node.link.rx_errors, 1u); /* wrong sequence number */
    CHECK_EQ(sim.hw.violations, 0u);
}

static void test_lost_flow_control(void)
{
    setup(5u);
    CHECK(prepare_download(IMAGE_SIZE));
    sim_bus_drop_nth(&sim.bus, UDS_NODE_TX_ID, 1u);
    CHECK(transfer_all());
    CHECK(finish_download());
    CHECK_EQ(retries, 1u);
    CHECK_EQ(sim.tester.tx_errors, 1u); /* tester: N_Bs timeout */
    CHECK_EQ(sim.node.link.rx_errors, 1u); /* ECU: N_Cr timeout */
}

static void test_lost_response(void)
{
    uint32_t writes;

    setup(6u);
    CHECK(prepare_download(IMAGE_SIZE));
    sim_bus_drop_nth(&sim.bus, UDS_NODE_TX_ID, 2u); /* FC, then the 76 01 response */
    CHECK(transfer_all());
    writes = sim.hw.write_count;
    CHECK(finish_download());
    CHECK_EQ(retries, 1u);
    CHECK_EQ(writes, (IMAGE_SIZE + UDS_MAX_BLOCK_DATA - 1u) / UDS_MAX_BLOCK_DATA); /* repeat not written */
    CHECK_EQ(sim.hw.violations, 0u);
    CHECK(memcmp(sim.hw.mem, image, IMAGE_SIZE) == 0);
}

static void test_random_frame_loss(void)
{
    uint32_t total = 0u;

    for (uint32_t seed = 10u; seed < 30u; seed++) {
        setup(seed);
        CHECK(prepare_download(IMAGE_SIZE));
        sim.tester_present_ms = 2000u; /* keeps the session alive while blocks are retried */
        sim.tester_present_last = sim.bus.now;
        sim.bus.drop_permille = 5u;
        CHECK(transfer_all());
        sim.bus.drop_permille = 0u;
        CHECK(finish_download());
        CHECK_EQ(sim.hw.violations, 0u);
        CHECK(memcmp(sim.hw.mem, image, IMAGE_SIZE) == 0);
        total += retries;
    }
    CHECK(total > 0u);
}

int main(void)
{
    RUN(test_program_image);
    RUN(test_frame_format);
    RUN(test_functional_tester_present);
    RUN(test_lost_consecutive_frame);
    RUN(test_lost_flow_control);
    RUN(test_lost_response);
    RUN(test_random_frame_loss);
    TEST_EXIT();
}
