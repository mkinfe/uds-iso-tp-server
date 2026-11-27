/* UDS server unit tests: every service, the NRC order, security access and the download rules. */
#include <string.h>

#include "sim.h"
#include "test_util.h"
#include "uds/crc32.h"
#include "uds/uds_key.h"
#include "uds/uds_server.h"

static sim_hw_t hw;
static uds_server_t srv;
static uint8_t resp[600];
static uint16_t rlen;
static uint32_t now;

#define REQ(...)  send_req((const uint8_t[]){ __VA_ARGS__ }, (uint16_t)sizeof((const uint8_t[]){ __VA_ARGS__ }), false)
#define FREQ(...) send_req((const uint8_t[]){ __VA_ARGS__ }, (uint16_t)sizeof((const uint8_t[]){ __VA_ARGS__ }), true)

static uint16_t send_req(const uint8_t *r, uint16_t n, bool functional)
{
    rlen = uds_server_process(&srv, r, n, functional, now, resp, (uint16_t)sizeof resp);
    return rlen;
}

static bool is_nrc(uint8_t sid, uint8_t nrc)
{
    return (rlen == 3u) && (resp[0] == UDS_NEGATIVE_RESPONSE) && (resp[1] == sid) && (resp[2] == nrc);
}

static bool is_pos(uint8_t sid)
{
    return (rlen > 0u) && (resp[0] == (uint8_t)(sid + UDS_POSITIVE_OFFSET));
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24u);
    p[1] = (uint8_t)(v >> 16u);
    p[2] = (uint8_t)(v >> 8u);
    p[3] = (uint8_t)v;
}

static void setup(void)
{
    uds_config_t cfg;

    sim_hw_init(&hw, 7u);
    sim_hw_config(&hw, &cfg);
    CHECK(uds_server_init(&srv, &cfg, 0u));
    now = SIM_SEC_DELAY; /* past the start-up delay */
}

static void extended(void)
{
    REQ(0x10u, 0x03u);
    CHECK(is_pos(0x10u));
}

static void programming(void)
{
    extended();
    REQ(0x10u, 0x02u);
    CHECK(is_pos(0x10u));
}

static void send_key(bool correct)
{
    uint8_t req[2u + UDS_KEY_SIZE];

    req[0] = 0x27u;
    req[1] = 0x02u;
    uds_key_compute(sim_secret, SIM_SECRET_LEN, srv.seed, UDS_SECURITY_LEVEL, &req[2]);
    if (!correct) {
        req[2] ^= 0x01u;
    }
    (void)send_req(req, (uint16_t)sizeof req, false);
}

static void unlock(void)
{
    REQ(0x27u, 0x01u);
    CHECK(is_pos(0x27u));
    send_key(true);
    CHECK(is_pos(0x27u));
    CHECK(srv.unlocked);
}

static void erase(uint32_t addr, uint32_t size)
{
    uint8_t r[12] = { 0x31u, 0x01u, 0xFFu, 0x00u };

    put32(&r[4], addr);
    put32(&r[8], size);
    (void)send_req(r, 12u, false);
}

static void request_download(uint32_t addr, uint32_t size)
{
    uint8_t r[11] = { 0x34u, 0x00u, 0x44u };

    put32(&r[3], addr);
    put32(&r[7], size);
    (void)send_req(r, 11u, false);
}

static void transfer(uint8_t bsc, const uint8_t *data, uint16_t n)
{
    uint8_t r[2u + 300u];

    r[0] = 0x36u;
    r[1] = bsc;
    (void)memcpy(&r[2], data, n);
    (void)send_req(r, (uint16_t)(n + 2u), false);
}

static void check_memory(uint32_t crc)
{
    uint8_t r[8] = { 0x31u, 0x01u, 0x02u, 0x02u };

    put32(&r[4], crc);
    (void)send_req(r, 8u, false);
}

static void test_init_rejects_bad_config(void)
{
    uds_config_t cfg;

    sim_hw_init(&hw, 1u);
    sim_hw_config(&hw, &cfg);
    cfg.platform.write = NULL;
    CHECK(!uds_server_init(&srv, &cfg, 0u));
    sim_hw_config(&hw, &cfg);
    cfg.secret_len = 0u;
    CHECK(!uds_server_init(&srv, &cfg, 0u));
    sim_hw_config(&hw, &cfg);
    cfg.mem_start = 0xFFFFFF00u;
    cfg.mem_size = 0x200u;
    CHECK(!uds_server_init(&srv, &cfg, 0u));
    sim_hw_config(&hw, &cfg);
    cfg.max_attempts = 0u;
    CHECK(!uds_server_init(&srv, &cfg, 0u));
    CHECK(!uds_server_init(NULL, &cfg, 0u));
    CHECK_EQ(uds_server_process(&srv, (const uint8_t[]){ 0x3Eu, 0x00u }, 2u, false, 0u, resp, 10u), 0u);
}

static void test_session_control(void)
{
    setup();
    REQ(0x10u, 0x01u);
    CHECK_EQ(rlen, 6u);
    CHECK(memcmp(resp, (const uint8_t[]){ 0x50u, 0x01u, 0x00u, 0x32u, 0x01u, 0xF4u }, 6u) == 0);
    REQ(0x10u, 0x02u);
    CHECK(is_nrc(0x10u, UDS_NRC_CONDITIONS_NOT_CORRECT)); /* programming only from extended */
    REQ(0x10u, 0x04u);
    CHECK(is_nrc(0x10u, UDS_NRC_SUBFUNCTION_NOT_SUPPORTED));
    REQ(0x10u);
    CHECK(is_nrc(0x10u, UDS_NRC_INCORRECT_LENGTH));
    REQ(0x10u, 0x03u, 0x00u);
    CHECK(is_nrc(0x10u, UDS_NRC_INCORRECT_LENGTH));
    REQ(0x10u, 0x83u); /* suppressPosRspMsgIndicationBit */
    CHECK_EQ(rlen, 0u);
    CHECK_EQ(srv.session, UDS_SESSION_EXTENDED);
    REQ(0x10u, 0x02u);
    CHECK(is_pos(0x10u));
    CHECK_EQ(srv.session, UDS_SESSION_PROGRAMMING);
}

static void test_unknown_service_and_session_table(void)
{
    setup();
    REQ(0x99u);
    CHECK(is_nrc(0x99u, UDS_NRC_SERVICE_NOT_SUPPORTED));
    REQ(0x27u, 0x01u);
    CHECK(is_nrc(0x27u, UDS_NRC_SERVICE_NOT_SUPPORTED_IN_SESSION));
    REQ(0x2Eu, 0x01u, 0x00u, 1u, 2u, 3u, 4u);
    CHECK(is_nrc(0x2Eu, UDS_NRC_SERVICE_NOT_SUPPORTED_IN_SESSION));
    REQ(0x34u, 0x00u, 0x44u);
    CHECK(is_nrc(0x34u, UDS_NRC_SERVICE_NOT_SUPPORTED_IN_SESSION));
    extended();
    REQ(0x31u, 0x01u, 0xFFu, 0x00u);
    CHECK(is_nrc(0x31u, UDS_NRC_SERVICE_NOT_SUPPORTED_IN_SESSION));
}

static void test_functional_addressing(void)
{
    setup();
    FREQ(0x99u);
    CHECK_EQ(rlen, 0u); /* 0x11 is not sent for functional requests */
    FREQ(0x10u, 0x05u);
    CHECK_EQ(rlen, 0u);
    FREQ(0x22u, 0x12u, 0x34u);
    CHECK_EQ(rlen, 0u);
    FREQ(0x27u, 0x01u);
    CHECK_EQ(rlen, 0u);
    FREQ(0x3Eu, 0x80u);
    CHECK_EQ(rlen, 0u);
    FREQ(0x3Eu, 0x00u);
    CHECK_EQ(rlen, 2u);
    CHECK(is_pos(0x3Eu));
    FREQ(0x10u);
    CHECK(is_nrc(0x10u, UDS_NRC_INCORRECT_LENGTH)); /* other NRCs are still sent */
}

static void test_tester_present_and_reset(void)
{
    setup();
    REQ(0x3Eu, 0x00u);
    CHECK_EQ(rlen, 2u);
    CHECK_EQ(resp[1], 0x00u);
    REQ(0x3Eu, 0x01u);
    CHECK(is_nrc(0x3Eu, UDS_NRC_SUBFUNCTION_NOT_SUPPORTED));
    REQ(0x3Eu);
    CHECK(is_nrc(0x3Eu, UDS_NRC_INCORRECT_LENGTH));

    REQ(0x11u, 0x02u);
    CHECK(is_nrc(0x11u, UDS_NRC_SUBFUNCTION_NOT_SUPPORTED));
    CHECK_EQ(uds_server_take_reset(&srv), 0u);
    REQ(0x11u, 0x01u);
    CHECK_EQ(rlen, 2u);
    CHECK(is_pos(0x11u));
    CHECK_EQ(uds_server_take_reset(&srv), 1u);
    CHECK_EQ(uds_server_take_reset(&srv), 0u);
    REQ(0x11u, 0x83u);
    CHECK_EQ(rlen, 0u);
    CHECK_EQ(uds_server_take_reset(&srv), 3u);
}

static void test_read_data_by_identifier(void)
{
    uint8_t small[UDS_MIN_RESPONSE_SIZE];

    setup();
    REQ(0x22u, 0xF1u, 0x90u);
    CHECK_EQ(rlen, 20u);
    CHECK(is_pos(0x22u));
    CHECK_EQ(resp[1], 0xF1u);
    CHECK_EQ(resp[2], 0x90u);
    CHECK(memcmp(&resp[3], hw.did_vin, 17u) == 0);
    REQ(0x22u, 0xF1u, 0x95u, 0x12u, 0x34u, 0xF1u, 0x8Cu); /* unknown 0x1234 is skipped */
    CHECK_EQ(rlen, 1u + 6u + 12u);
    CHECK_EQ(resp[7], 0xF1u);
    CHECK_EQ(resp[8], 0x8Cu);
    REQ(0x22u, 0x12u, 0x34u);
    CHECK(is_nrc(0x22u, UDS_NRC_REQUEST_OUT_OF_RANGE));
    REQ(0x22u, 0xF1u);
    CHECK(is_nrc(0x22u, UDS_NRC_INCORRECT_LENGTH));
    REQ(0x22u, 1u, 0u, 1u, 0u, 1u, 0u, 1u, 0u, 1u, 0u, 1u, 0u, 1u, 0u, 1u, 0u, 1u, 0u); /* 9 identifiers */
    CHECK(is_nrc(0x22u, UDS_NRC_INCORRECT_LENGTH));
    rlen = uds_server_process(&srv, (const uint8_t[]){ 0x22u, 0xF1u, 0x90u }, 3u, false, now, small, sizeof small);
    CHECK_EQ(rlen, 3u);
    CHECK_EQ(small[2], UDS_NRC_RESPONSE_TOO_LONG); /* 20-byte VIN response */
    rlen = uds_server_process(&srv, (const uint8_t[]){ 0x3Eu, 0x00u }, 2u, false, now, small, sizeof small - 1u);
    CHECK_EQ(rlen, 0u); /* buffer below the documented minimum */
}

static void test_write_data_by_identifier(void)
{
    setup();
    extended();
    REQ(0x2Eu, 0x01u, 0x00u, 0xDEu, 0xADu, 0xBEu, 0xEFu);
    CHECK_EQ(rlen, 3u);
    CHECK(memcmp(resp, (const uint8_t[]){ 0x6Eu, 0x01u, 0x00u }, 3u) == 0);
    CHECK(memcmp(hw.did_config, (const uint8_t[]){ 0xDEu, 0xADu, 0xBEu, 0xEFu }, 4u) == 0);
    REQ(0x2Eu, 0x01u, 0x00u, 0x01u);
    CHECK(is_nrc(0x2Eu, UDS_NRC_INCORRECT_LENGTH));
    REQ(0x2Eu, 0x01u, 0x00u);
    CHECK(is_nrc(0x2Eu, UDS_NRC_INCORRECT_LENGTH));
    REQ(0x2Eu, 0xF1u, 0x8Cu, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u);
    CHECK(is_nrc(0x2Eu, UDS_NRC_REQUEST_OUT_OF_RANGE)); /* read only */
    REQ(0x2Eu, 0x55u, 0x55u, 0u);
    CHECK(is_nrc(0x2Eu, UDS_NRC_REQUEST_OUT_OF_RANGE));
    REQ(0x2Eu, 0xF1u, 0x90u, '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '1', '2', '3', '4', '5', '6', '7');
    CHECK(is_nrc(0x2Eu, UDS_NRC_SECURITY_ACCESS_DENIED));
    CHECK_EQ(hw.did_vin[0], 'W');
    unlock();
    REQ(0x2Eu, 0xF1u, 0x90u, '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '1', '2', '3', '4', '5', '6', '7');
    CHECK(is_pos(0x2Eu));
    CHECK_EQ(hw.did_vin[0], '1');
}

static void test_security_access(void)
{
    uint8_t seed1[UDS_SEED_SIZE];
    uint8_t zero[UDS_SEED_SIZE];

    setup();
    now = 0u;
    extended();
    REQ(0x27u, 0x01u);
    CHECK(is_nrc(0x27u, UDS_NRC_TIME_DELAY_NOT_EXPIRED)); /* start-up delay */
    now = SIM_SEC_DELAY - 1u;
    REQ(0x27u, 0x01u);
    CHECK(is_nrc(0x27u, UDS_NRC_TIME_DELAY_NOT_EXPIRED));
    now = SIM_SEC_DELAY;
    send_key(true);
    CHECK(is_nrc(0x27u, UDS_NRC_REQUEST_SEQUENCE_ERROR)); /* key without seed */
    REQ(0x27u, 0x01u);
    CHECK_EQ(rlen, 2u + UDS_SEED_SIZE);
    CHECK_EQ(resp[1], 0x01u);
    (void)memcpy(seed1, &resp[2], UDS_SEED_SIZE);
    REQ(0x27u, 0x01u);
    CHECK(memcmp(seed1, &resp[2], UDS_SEED_SIZE) != 0); /* fresh seed every request */
    REQ(0x27u, 0x02u, 0x00u);
    CHECK(is_nrc(0x27u, UDS_NRC_INCORRECT_LENGTH));
    REQ(0x27u, 0x01u, 0x00u);
    CHECK(is_nrc(0x27u, UDS_NRC_INCORRECT_LENGTH));
    REQ(0x27u, 0x05u);
    CHECK(is_nrc(0x27u, UDS_NRC_SUBFUNCTION_NOT_SUPPORTED));
    send_key(true);
    CHECK_EQ(rlen, 2u);
    CHECK(memcmp(resp, (const uint8_t[]){ 0x67u, 0x02u }, 2u) == 0);
    REQ(0x27u, 0x01u);
    (void)memset(zero, 0, sizeof zero);
    CHECK(memcmp(&resp[2], zero, UDS_SEED_SIZE) == 0); /* already unlocked */
    REQ(0x10u, 0x03u);
    CHECK(!srv.unlocked); /* a session change locks again */

    REQ(0x27u, 0x01u);
    send_key(false);
    CHECK(is_nrc(0x27u, UDS_NRC_INVALID_KEY));
    send_key(true);
    CHECK(is_nrc(0x27u, UDS_NRC_REQUEST_SEQUENCE_ERROR)); /* one attempt per seed */
    REQ(0x27u, 0x01u);
    send_key(false);
    CHECK(is_nrc(0x27u, UDS_NRC_INVALID_KEY));
    REQ(0x27u, 0x01u);
    send_key(false);
    CHECK(is_nrc(0x27u, UDS_NRC_EXCEEDED_ATTEMPTS));
    now += SIM_SEC_DELAY - 1u;
    REQ(0x27u, 0x01u);
    CHECK(is_nrc(0x27u, UDS_NRC_TIME_DELAY_NOT_EXPIRED));
    now += 1u;
    unlock();

    REQ(0x10u, 0x03u);
    hw.fail_random = true;
    REQ(0x27u, 0x01u);
    CHECK(is_nrc(0x27u, UDS_NRC_CONDITIONS_NOT_CORRECT));
    send_key(true);
    CHECK(is_nrc(0x27u, UDS_NRC_REQUEST_SEQUENCE_ERROR));
}

static void test_s3_timeout(void)
{
    setup();
    programming();
    unlock();
    erase(SIM_FLASH_BASE, 0x1000u);
    request_download(SIM_FLASH_BASE, 0x10u);
    CHECK(srv.download_active);
    now += SIM_S3_MS - 1000u;
    REQ(0x3Eu, 0x80u); /* keeps the session alive */
    now += SIM_S3_MS - 1u;
    uds_server_poll(&srv, now);
    CHECK_EQ(srv.session, UDS_SESSION_PROGRAMMING);
    now += 1u;
    uds_server_poll(&srv, now);
    CHECK_EQ(srv.session, UDS_SESSION_DEFAULT);
    CHECK(!srv.unlocked);
    CHECK(!srv.download_active);
}

static void test_routine_control(void)
{
    setup();
    programming();
    check_memory(0u);
    CHECK(is_nrc(0x31u, UDS_NRC_SECURITY_ACCESS_DENIED));
    erase(SIM_FLASH_BASE, 0x1000u);
    CHECK(is_nrc(0x31u, UDS_NRC_SECURITY_ACCESS_DENIED));
    CHECK_EQ(hw.erase_count, 0u);
    unlock();
    REQ(0x31u, 0x01u, 0x02u, 0x02u, 0u, 0u, 0u);
    CHECK(is_nrc(0x31u, UDS_NRC_INCORRECT_LENGTH));
    erase(SIM_FLASH_BASE + SIM_FLASH_SIZE - 0x10u, 0x20u);
    CHECK(is_nrc(0x31u, UDS_NRC_REQUEST_OUT_OF_RANGE));
    erase(0xFFFFFFF0u, 0x20u);
    CHECK(is_nrc(0x31u, UDS_NRC_REQUEST_OUT_OF_RANGE));
    erase(SIM_FLASH_BASE, 0u);
    CHECK(is_nrc(0x31u, UDS_NRC_REQUEST_OUT_OF_RANGE));
    REQ(0x31u, 0x01u, 0x12u, 0x34u);
    CHECK(is_nrc(0x31u, UDS_NRC_REQUEST_OUT_OF_RANGE));
    REQ(0x31u, 0x02u, 0xFFu, 0x00u);
    CHECK(is_nrc(0x31u, UDS_NRC_SUBFUNCTION_NOT_SUPPORTED));
    REQ(0x31u, 0x01u, 0xFFu);
    CHECK(is_nrc(0x31u, UDS_NRC_INCORRECT_LENGTH));
    REQ(0x31u, 0x01u, 0xFFu, 0x00u, 0x00u);
    CHECK(is_nrc(0x31u, UDS_NRC_INCORRECT_LENGTH));
    check_memory(0u);
    CHECK(is_nrc(0x31u, UDS_NRC_REQUEST_SEQUENCE_ERROR)); /* nothing downloaded */
    hw.fail_erase = true;
    erase(SIM_FLASH_BASE, 0x1000u);
    CHECK(is_nrc(0x31u, UDS_NRC_GENERAL_PROGRAMMING_FAILURE));
    hw.fail_erase = false;
    erase(SIM_FLASH_BASE, 0x1000u);
    CHECK_EQ(rlen, 5u);
    CHECK(memcmp(resp, (const uint8_t[]){ 0x71u, 0x01u, 0xFFu, 0x00u, 0x00u }, 5u) == 0);
    CHECK_EQ(hw.erase_count, 1u);
}

static void test_download_sequence(void)
{
    uint8_t image[600];

    for (uint32_t i = 0u; i < sizeof image; i++) {
        image[i] = (uint8_t)(i ^ 0x5Au);
    }
    setup();
    programming();
    REQ(0x36u);
    CHECK(is_nrc(0x36u, UDS_NRC_INCORRECT_LENGTH));
    REQ(0x34u, 0x00u);
    CHECK(is_nrc(0x34u, UDS_NRC_INCORRECT_LENGTH));
    transfer(1u, image, 10u);
    CHECK(is_nrc(0x36u, UDS_NRC_REQUEST_SEQUENCE_ERROR));
    request_download(SIM_FLASH_BASE, 600u);
    CHECK(is_nrc(0x34u, UDS_NRC_SECURITY_ACCESS_DENIED));
    unlock();
    request_download(SIM_FLASH_BASE, 600u);
    CHECK(is_nrc(0x34u, UDS_NRC_UPLOAD_DOWNLOAD_NOT_ACCEPTED)); /* not erased */
    erase(SIM_FLASH_BASE + 0x100u, 0x100u);
    request_download(SIM_FLASH_BASE, 600u);
    CHECK(is_nrc(0x34u, UDS_NRC_UPLOAD_DOWNLOAD_NOT_ACCEPTED)); /* outside the erased range */
    erase(SIM_FLASH_BASE, 0x1000u);
    REQ(0x34u, 0x11u, 0x44u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u);
    CHECK(is_nrc(0x34u, UDS_NRC_REQUEST_OUT_OF_RANGE)); /* compression not supported */
    REQ(0x34u, 0x00u, 0x33u, 0u, 0u, 0u, 0u, 0u, 0u);
    CHECK(is_nrc(0x34u, UDS_NRC_REQUEST_OUT_OF_RANGE));
    REQ(0x34u, 0x00u, 0x44u, 0u, 1u, 0u, 0u);
    CHECK(is_nrc(0x34u, UDS_NRC_INCORRECT_LENGTH));
    request_download(SIM_FLASH_BASE + SIM_FLASH_SIZE, 1u);
    CHECK(is_nrc(0x34u, UDS_NRC_REQUEST_OUT_OF_RANGE));
    request_download(SIM_FLASH_BASE, 600u);
    CHECK_EQ(rlen, 4u);
    CHECK(memcmp(resp, (const uint8_t[]){ 0x74u, 0x20u, 0x01u, 0x02u }, 4u) == 0);
    request_download(SIM_FLASH_BASE, 600u);
    CHECK(is_nrc(0x34u, UDS_NRC_CONDITIONS_NOT_CORRECT));
    erase(SIM_FLASH_BASE, 0x1000u);
    CHECK(is_nrc(0x31u, UDS_NRC_CONDITIONS_NOT_CORRECT)); /* no erase during a download */

    transfer(2u, image, 10u);
    CHECK(is_nrc(0x36u, UDS_NRC_WRONG_BLOCK_SEQUENCE_COUNTER));
    transfer(1u, image, 0u);
    CHECK(is_nrc(0x36u, UDS_NRC_INCORRECT_LENGTH));
    transfer(1u, image, 257u);
    CHECK(is_nrc(0x36u, UDS_NRC_INCORRECT_LENGTH));
    REQ(0x37u);
    CHECK(is_nrc(0x37u, UDS_NRC_REQUEST_SEQUENCE_ERROR)); /* incomplete */
    transfer(1u, image, 256u);
    CHECK_EQ(rlen, 2u);
    CHECK(memcmp(resp, (const uint8_t[]){ 0x76u, 0x01u }, 2u) == 0);
    CHECK_EQ(hw.write_count, 1u);
    transfer(1u, image, 256u); /* repeated after a lost response: acknowledged, not written */
    CHECK(is_pos(0x36u));
    CHECK_EQ(hw.write_count, 1u);
    transfer(3u, image, 10u);
    CHECK(is_nrc(0x36u, UDS_NRC_WRONG_BLOCK_SEQUENCE_COUNTER));
    transfer(2u, &image[256], 256u);
    CHECK(is_pos(0x36u));
    transfer(3u, &image[511], 89u); /* data is irrelevant, only the length is checked */
    CHECK(is_nrc(0x36u, UDS_NRC_TRANSFER_DATA_SUSPENDED)); /* more than announced */
    transfer(3u, &image[512], 88u);
    CHECK(is_pos(0x36u));
    REQ(0x37u, 0x00u);
    CHECK(is_nrc(0x37u, UDS_NRC_INCORRECT_LENGTH));
    REQ(0x37u);
    CHECK_EQ(rlen, 1u);
    CHECK_EQ(resp[0], 0x77u);
    CHECK(memcmp(&hw.mem[0], image, 600u) == 0);
    CHECK_EQ(hw.violations, 0u);

    check_memory(uds_crc32(0u, image, 600u));
    CHECK_EQ(rlen, 5u);
    CHECK(memcmp(resp, (const uint8_t[]){ 0x71u, 0x01u, 0x02u, 0x02u, 0x00u }, 5u) == 0);
    check_memory(uds_crc32(0u, image, 600u) ^ 1u);
    CHECK_EQ(resp[4], 0x01u);
    request_download(SIM_FLASH_BASE, 600u);
    CHECK(is_nrc(0x34u, UDS_NRC_UPLOAD_DOWNLOAD_NOT_ACCEPTED)); /* the erase was consumed */
    REQ(0x37u);
    CHECK(is_nrc(0x37u, UDS_NRC_REQUEST_SEQUENCE_ERROR));
}

static void test_block_counter_wraps(void)
{
    uint8_t byte = 0x42u;
    uint8_t bsc = 1u;

    setup();
    programming();
    unlock();
    erase(SIM_FLASH_BASE, 0x200u);
    request_download(SIM_FLASH_BASE, 300u);
    for (uint32_t i = 0u; i < 300u; i++) {
        transfer(bsc, &byte, 1u);
        CHECK(is_pos(0x36u));
        bsc = (uint8_t)(bsc + 1u); /* 0xFF is followed by 0x00 */
    }
    REQ(0x37u);
    CHECK(is_pos(0x37u));
    CHECK_EQ(hw.violations, 0u);
    CHECK_EQ(hw.mem[299], 0x42u);
    CHECK_EQ(hw.mem[300], 0xFFu);
}

static void test_write_failure_aborts_download(void)
{
    uint8_t data[16] = { 0u };

    setup();
    programming();
    unlock();
    erase(SIM_FLASH_BASE, 0x100u);
    request_download(SIM_FLASH_BASE, 32u);
    hw.fail_write = true;
    transfer(1u, data, 16u);
    CHECK(is_nrc(0x36u, UDS_NRC_GENERAL_PROGRAMMING_FAILURE));
    hw.fail_write = false;
    transfer(1u, data, 16u);
    CHECK(is_nrc(0x36u, UDS_NRC_REQUEST_SEQUENCE_ERROR));
    request_download(SIM_FLASH_BASE, 32u);
    CHECK(is_nrc(0x34u, UDS_NRC_UPLOAD_DOWNLOAD_NOT_ACCEPTED)); /* must erase again */
}

int main(void)
{
    RUN(test_init_rejects_bad_config);
    RUN(test_session_control);
    RUN(test_unknown_service_and_session_table);
    RUN(test_functional_addressing);
    RUN(test_tester_present_and_reset);
    RUN(test_read_data_by_identifier);
    RUN(test_write_data_by_identifier);
    RUN(test_security_access);
    RUN(test_s3_timeout);
    RUN(test_routine_control);
    RUN(test_download_sequence);
    RUN(test_block_counter_wraps);
    RUN(test_write_failure_aborts_download);
    TEST_EXIT();
}
