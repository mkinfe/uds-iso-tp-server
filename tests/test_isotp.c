/* ISO-TP unit tests: two links on a simulated bus plus hand-made frames for the error paths. */
#include <string.h>

#include "sim.h"
#include "test_util.h"
#include "uds/isotp.h"

#define A_TX 0x100u /* = B_RX */
#define B_TX 0x200u /* = A_RX */
#define PAD  0x55u

static sim_bus_t bus;
static isotp_link_t a;
static isotp_link_t b;
static uint8_t a_rx[ISOTP_MAX_MESSAGE];
static uint8_t a_tx[ISOTP_MAX_MESSAGE];
static uint8_t b_rx[ISOTP_MAX_MESSAGE];
static uint8_t b_tx[ISOTP_MAX_MESSAGE];
static uint8_t msg[ISOTP_MAX_MESSAGE];

static void link_config(isotp_config_t *c, uint32_t tx, uint32_t rx, uint8_t *rxb, uint16_t rx_size, uint8_t *txb)
{
    (void)memset(c, 0, sizeof *c);
    c->tx_id = tx;
    c->rx_id = rx;
    c->padding = PAD;
    c->max_wait_frames = 2u;
    c->timeout_ms = 1000u;
    c->send = sim_bus_send;
    c->send_ctx = &bus;
    c->rx_buf = rxb;
    c->rx_buf_size = rx_size;
    c->tx_buf = txb;
    c->tx_buf_size = (uint16_t)ISOTP_MAX_MESSAGE;
}

/* A sends with BS/STmin taken from B's flow control; B receives into a buffer of b_rx_size */
static void setup(uint8_t b_bs, uint8_t b_st, uint16_t b_rx_size)
{
    isotp_config_t c;

    sim_bus_init(&bus, 1u);
    link_config(&c, A_TX, B_TX, a_rx, (uint16_t)sizeof a_rx, a_tx);
    CHECK_EQ(isotp_init(&a, &c), ISOTP_OK);
    link_config(&c, B_TX, A_TX, b_rx, b_rx_size, b_tx);
    c.block_size = b_bs;
    c.st_min = b_st;
    CHECK_EQ(isotp_init(&b, &c), ISOTP_OK);
    for (uint32_t i = 0u; i < sizeof msg; i++) {
        msg[i] = (uint8_t)(i * 7u + 3u);
    }
}

static void deliver(void)
{
    sim_frame_t f;

    while (sim_bus_pop(&bus, &f)) {
        isotp_on_can_frame(&a, f.id, f.data, ISOTP_CAN_DL, bus.now);
        isotp_on_can_frame(&b, f.id, f.data, ISOTP_CAN_DL, bus.now);
    }
}

static void pump(uint32_t ms)
{
    for (uint32_t i = 0u; i < ms; i++) {
        deliver();
        bus.now++;
        isotp_poll(&a, bus.now);
        isotp_poll(&b, bus.now);
    }
    deliver();
}

static void tick(isotp_link_t *l, uint32_t ms)
{
    for (uint32_t i = 0u; i < ms; i++) {
        bus.now++;
        isotp_poll(l, bus.now);
    }
}

static void inject(isotp_link_t *l, uint32_t id, uint8_t b0, uint8_t b1, uint8_t b2, uint8_t dlc)
{
    uint8_t f[ISOTP_CAN_DL];

    (void)memset(f, 0, sizeof f);
    f[0] = b0;
    f[1] = b1;
    f[2] = b2;
    isotp_on_can_frame(l, id, f, dlc, bus.now);
}

static void flush(void)
{
    sim_frame_t f;

    while (sim_bus_pop(&bus, &f)) {
    }
}

static void test_single_frames(void)
{
    sim_frame_t f;
    const uint8_t *rx;
    uint16_t len = 0u;

    setup(0u, 0u, (uint16_t)sizeof b_rx);
    for (uint16_t n = 1u; n <= 7u; n++) {
        CHECK_EQ(isotp_send(&a, msg, n, bus.now), ISOTP_OK);
        CHECK(!isotp_tx_busy(&a));
        CHECK(sim_bus_pop(&bus, &f));
        CHECK_EQ(f.id, A_TX);
        CHECK_EQ(f.data[0], n);
        CHECK(memcmp(&f.data[1], msg, n) == 0);
        for (uint32_t i = 1u + n; i < ISOTP_CAN_DL; i++) {
            CHECK_EQ(f.data[i], PAD);
        }
        isotp_on_can_frame(&b, f.id, f.data, ISOTP_CAN_DL, bus.now);
        rx = isotp_rx_get(&b, &len);
        CHECK(rx != NULL);
        CHECK_EQ(len, n);
        CHECK(memcmp(rx, msg, n) == 0);
        isotp_rx_release(&b);
        CHECK(isotp_rx_get(&b, &len) == NULL);
    }
}

static void test_max_message(void)
{
    const uint8_t *rx;
    uint16_t len = 0u;

    setup(0u, 0u, (uint16_t)sizeof b_rx);
    CHECK_EQ(isotp_send(&a, msg, ISOTP_MAX_MESSAGE, bus.now), ISOTP_OK);
    CHECK_EQ(isotp_send(&a, msg, 10u, bus.now), ISOTP_ERR_BUSY);
    pump(5u);
    rx = isotp_rx_get(&b, &len);
    CHECK(rx != NULL);
    CHECK_EQ(len, ISOTP_MAX_MESSAGE);
    CHECK(memcmp(rx, msg, ISOTP_MAX_MESSAGE) == 0);
    CHECK_EQ(sim_bus_count(&bus, A_TX), 1u + 585u); /* FF + ceil(4089 / 7) CF */
    CHECK_EQ(sim_bus_count(&bus, B_TX), 1u);        /* BS 0: one flow control */
    CHECK(!isotp_tx_busy(&a));
    CHECK_EQ(a.last_tx_result, ISOTP_RESULT_NONE);
}

static void test_block_size_and_st_min(void)
{
    uint32_t last_cf = 0u;
    bool have_cf = false;
    uint32_t cfs = 0u;
    uint16_t len = 0u;

    setup(3u, 5u, (uint16_t)sizeof b_rx);
    CHECK_EQ(isotp_send(&a, msg, 100u, bus.now), ISOTP_OK);
    pump(200u);
    CHECK(isotp_rx_get(&b, &len) != NULL);
    CHECK_EQ(len, 100u);
    CHECK(memcmp(b_rx, msg, 100u) == 0);
    CHECK_EQ(sim_bus_count(&bus, B_TX), 5u); /* after FF, then after CF 3, 6, 9 and 12 of 14 */
    for (uint32_t i = 0u; i < bus.log_count; i++) {
        const sim_frame_t *f = &bus.log[i];
        if (f->id == B_TX) {
            have_cf = false; /* STmin is measured inside a block */
        }
        else if ((f->data[0] >> 4u) == 2u) {
            if (have_cf) {
                CHECK((f->t - last_cf) >= 5u);
            }
            last_cf = f->t;
            have_cf = true;
            cfs++;
        }
        else {
        }
    }
    CHECK_EQ(cfs, 14u);
}

/* time between the first two consecutive frames after a flow control with the given STmin */
static uint32_t cf_gap(uint8_t st)
{
    sim_frame_t f;
    uint32_t t[2] = { 0u, 0u };
    uint32_t n = 0u;

    setup(0u, 0u, (uint16_t)sizeof b_rx);
    CHECK_EQ(isotp_send(&a, msg, 30u, bus.now), ISOTP_OK);
    flush();
    inject(&a, B_TX, 0x30u, 0u, st, 3u);
    for (uint32_t i = 0u; (i < 300u) && (n < 2u); i++) {
        while ((n < 2u) && sim_bus_pop(&bus, &f)) {
            t[n] = f.t;
            n++;
        }
        tick(&a, 1u);
    }
    CHECK_EQ(n, 2u);
    return t[1] - t[0];
}

static void test_st_min_encodings(void)
{
    CHECK_EQ(cf_gap(0x00u), 0u);
    CHECK_EQ(cf_gap(0x0Au), 10u);
    CHECK_EQ(cf_gap(0xF3u), 1u);   /* 300 us, rounded up to the 1 ms tick */
    CHECK_EQ(cf_gap(0x80u), 127u); /* reserved: use the maximum */
    CHECK_EQ(cf_gap(0xFAu), 127u);
}

static void test_receiver_overflow(void)
{
    uint16_t len = 0u;

    setup(0u, 0u, 100u);
    CHECK_EQ(isotp_send(&a, msg, 200u, bus.now), ISOTP_OK);
    pump(10u);
    CHECK(isotp_rx_get(&b, &len) == NULL);
    CHECK_EQ(b.rx_errors, 1u);
    CHECK_EQ(b.last_rx_result, ISOTP_RESULT_OVERFLOW);
    CHECK(!isotp_tx_busy(&a));
    CHECK_EQ(a.last_tx_result, ISOTP_RESULT_OVERFLOW);
}

static void test_wait_frames(void)
{
    setup(0u, 0u, (uint16_t)sizeof b_rx);
    CHECK_EQ(isotp_send(&a, msg, 20u, bus.now), ISOTP_OK);
    inject(&a, B_TX, 0x31u, 0u, 0u, 3u);
    tick(&a, 900u);
    inject(&a, B_TX, 0x31u, 0u, 0u, 3u); /* a wait frame restarts N_Bs */
    tick(&a, 900u);
    CHECK(isotp_tx_busy(&a));
    inject(&a, B_TX, 0x30u, 0u, 0u, 3u);
    CHECK(!isotp_tx_busy(&a));
    CHECK_EQ(a.last_tx_result, ISOTP_RESULT_NONE);

    CHECK_EQ(isotp_send(&a, msg, 20u, bus.now), ISOTP_OK);
    for (uint32_t i = 0u; i < 3u; i++) {
        inject(&a, B_TX, 0x31u, 0u, 0u, 3u);
    }
    CHECK(!isotp_tx_busy(&a));
    CHECK_EQ(a.last_tx_result, ISOTP_RESULT_WFT_OVRN);
}

static void test_flow_status_errors(void)
{
    setup(0u, 0u, (uint16_t)sizeof b_rx);
    CHECK_EQ(isotp_send(&a, msg, 20u, bus.now), ISOTP_OK);
    inject(&a, B_TX, 0x30u, 0u, 0u, 2u); /* too short: ignored */
    CHECK(isotp_tx_busy(&a));
    inject(&a, B_TX, 0x35u, 0u, 0u, 3u);
    CHECK(!isotp_tx_busy(&a));
    CHECK_EQ(a.last_tx_result, ISOTP_RESULT_INVALID_FS);
    CHECK_EQ(a.tx_errors, 1u);
}

static void test_timeouts(void)
{
    sim_frame_t f;

    setup(0u, 0u, (uint16_t)sizeof b_rx);
    CHECK_EQ(isotp_send(&a, msg, 20u, bus.now), ISOTP_OK);
    tick(&a, 999u);
    CHECK(isotp_tx_busy(&a));
    tick(&a, 1u);
    CHECK(!isotp_tx_busy(&a));
    CHECK_EQ(a.last_tx_result, ISOTP_RESULT_TIMEOUT_BS);

    flush();
    inject(&b, A_TX, 0x10u, 20u, 0u, 8u);
    CHECK(sim_bus_pop(&bus, &f));
    CHECK_EQ(f.data[0], 0x30u); /* clear to send */
    tick(&b, 999u);
    CHECK_EQ(b.rx_errors, 0u);
    tick(&b, 1u);
    CHECK_EQ(b.rx_errors, 1u);
    CHECK_EQ(b.last_rx_result, ISOTP_RESULT_TIMEOUT_CR);
}

static void test_wrong_sequence_number(void)
{
    uint16_t len = 0u;

    setup(0u, 0u, (uint16_t)sizeof b_rx);
    inject(&b, A_TX, 0x10u, 20u, 0u, 8u);
    inject(&b, A_TX, 0x22u, 0u, 0u, 8u);
    CHECK_EQ(b.last_rx_result, ISOTP_RESULT_WRONG_SN);
    inject(&b, A_TX, 0x21u, 0u, 0u, 8u); /* reception already aborted */
    CHECK(isotp_rx_get(&b, &len) == NULL);
    CHECK_EQ(b.rx_errors, 1u);
}

static void test_single_frame_interrupts_reception(void)
{
    uint16_t len = 0u;

    setup(0u, 0u, (uint16_t)sizeof b_rx);
    inject(&b, A_TX, 0x10u, 20u, 0u, 8u);
    inject(&b, A_TX, 0x02u, 0x3Eu, 0x00u, 8u);
    CHECK_EQ(b.rx_errors, 1u);
    CHECK(isotp_rx_get(&b, &len) != NULL);
    CHECK_EQ(len, 2u);
    CHECK_EQ(b_rx[0], 0x3Eu);
}

static void test_received_message_is_held(void)
{
    sim_frame_t f;
    uint16_t len = 0u;

    setup(0u, 0u, (uint16_t)sizeof b_rx);
    inject(&b, A_TX, 0x01u, 0x11u, 0u, 8u);
    inject(&b, A_TX, 0x01u, 0x22u, 0u, 8u); /* dropped: previous message not released */
    CHECK(isotp_rx_get(&b, &len) != NULL);
    CHECK_EQ(b_rx[0], 0x11u);
    flush();
    inject(&b, A_TX, 0x10u, 20u, 0u, 8u);
    CHECK(sim_bus_pop(&bus, &f));
    CHECK_EQ(f.data[0], 0x32u); /* overflow */
    CHECK_EQ(b_rx[0], 0x11u);
    isotp_rx_release(&b);
    inject(&b, A_TX, 0x01u, 0x33u, 0u, 8u);
    CHECK(isotp_rx_get(&b, &len) != NULL);
    CHECK_EQ(b_rx[0], 0x33u);
}

static void test_ignored_frames(void)
{
    uint8_t f[ISOTP_CAN_DL] = { 0x02u, 0x10u, 0x01u, 0u, 0u, 0u, 0u, 0u };
    uint16_t len = 0u;

    setup(0u, 0u, (uint16_t)sizeof b_rx);
    isotp_on_can_frame(&b, 0x7FFu, f, 8u, bus.now); /* other id */
    isotp_on_can_frame(&b, A_TX, f, 0u, bus.now);   /* dlc 0 */
    isotp_on_can_frame(&b, A_TX, f, 9u, bus.now);   /* dlc > 8 */
    isotp_on_can_frame(&b, A_TX, f, 2u, bus.now);   /* SF longer than the frame */
    isotp_on_can_frame(&b, A_TX, NULL, 8u, bus.now);
    inject(&b, A_TX, 0x00u, 0u, 0u, 8u);            /* SF length 0 */
    inject(&b, A_TX, 0x08u, 0u, 0u, 8u);            /* SF length 8 (CAN FD escape) */
    inject(&b, A_TX, 0x10u, 7u, 0u, 8u);            /* FF that would fit a SF */
    inject(&b, A_TX, 0x10u, 20u, 0u, 7u);           /* FF with short dlc */
    inject(&b, A_TX, 0x21u, 0u, 0u, 8u);            /* CF while idle */
    inject(&b, A_TX, 0x30u, 0u, 0u, 8u);            /* FC while not sending */
    inject(&b, A_TX, 0x40u, 0u, 0u, 8u);            /* reserved PCI */
    CHECK(isotp_rx_get(&b, &len) == NULL);
    CHECK_EQ(b.rx_errors, 0u);
    CHECK_EQ(bus.q_count, 0u);
}

static void test_parameters_and_send_errors(void)
{
    isotp_config_t c;
    isotp_link_t l;

    setup(0u, 0u, (uint16_t)sizeof b_rx);
    link_config(&c, A_TX, B_TX, a_rx, 10u, a_tx);
    c.send = NULL;
    CHECK_EQ(isotp_init(&l, &c), ISOTP_ERR_PARAM);
    link_config(&c, A_TX, A_TX, a_rx, 10u, a_tx);
    CHECK_EQ(isotp_init(&l, &c), ISOTP_ERR_PARAM);
    link_config(&c, A_TX, B_TX, a_rx, 10u, a_tx);
    c.st_min = 0x80u;
    CHECK_EQ(isotp_init(&l, &c), ISOTP_ERR_PARAM);
    link_config(&c, A_TX, B_TX, a_rx, 10u, a_tx);
    c.timeout_ms = 0u;
    CHECK_EQ(isotp_init(&l, &c), ISOTP_ERR_PARAM);
    link_config(&c, 0x20000000u, B_TX, a_rx, 10u, a_tx);
    CHECK_EQ(isotp_init(&l, &c), ISOTP_ERR_PARAM);
    CHECK_EQ(isotp_init(NULL, &c), ISOTP_ERR_PARAM);

    CHECK_EQ(isotp_send(&a, msg, 0u, bus.now), ISOTP_ERR_PARAM);
    CHECK_EQ(isotp_send(&a, NULL, 5u, bus.now), ISOTP_ERR_PARAM);
    CHECK_EQ(isotp_send(&a, msg, (uint16_t)(ISOTP_MAX_MESSAGE + 1u), bus.now), ISOTP_ERR_PARAM);

    bus.fail_send = true;
    CHECK_EQ(isotp_send(&a, msg, 5u, bus.now), ISOTP_ERR_SEND);
    CHECK_EQ(a.last_tx_result, ISOTP_RESULT_SEND_FAILED);
    CHECK_EQ(isotp_send(&a, msg, 50u, bus.now), ISOTP_ERR_SEND);
    CHECK(!isotp_tx_busy(&a));
    bus.fail_send = false;
    CHECK_EQ(isotp_send(&a, msg, 50u, bus.now), ISOTP_OK);
    bus.fail_send = true;
    inject(&a, B_TX, 0x30u, 0u, 0u, 3u);
    CHECK(!isotp_tx_busy(&a));
    CHECK_EQ(a.last_tx_result, ISOTP_RESULT_SEND_FAILED);
}

int main(void)
{
    RUN(test_single_frames);
    RUN(test_max_message);
    RUN(test_block_size_and_st_min);
    RUN(test_st_min_encodings);
    RUN(test_receiver_overflow);
    RUN(test_wait_frames);
    RUN(test_flow_status_errors);
    RUN(test_timeouts);
    RUN(test_wrong_sequence_number);
    RUN(test_single_frame_interrupts_reception);
    RUN(test_received_message_is_held);
    RUN(test_ignored_frames);
    RUN(test_parameters_and_send_errors);
    TEST_EXIT();
}
