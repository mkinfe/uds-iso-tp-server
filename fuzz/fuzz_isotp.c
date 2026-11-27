/*
 * Fuzz target: ISO-TP. First byte even: command mode, arbitrary frames and timing are fed to a
 * sender and a receiver link. First byte odd: round trip, a message is sent between two links
 * while the remaining input bits decide which frames are lost. Invariants (abort on violation):
 * indices stay inside the buffers, links only send valid PCI types, and a delivered message is
 * always complete and identical to the sent one.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sim.h"
#include "uds/isotp.h"

#define FUZZ_ASSERT(c)                                                         \
    do {                                                                       \
        if (!(c)) {                                                            \
            (void)fprintf(stderr, "fuzz_isotp: invariant failed: %s\n", #c); \
            abort();                                                           \
        }                                                                      \
    } while (0)

#define A_TX     0x100u
#define B_TX     0x200u
#define B_RX_MAX 600u

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
size_t fuzz_seed_input(uint8_t *buf, size_t max);

static sim_bus_t bus;
static isotp_link_t a;
static isotp_link_t b;
static uint8_t a_rx[64];
static uint8_t a_tx[ISOTP_MAX_MESSAGE];
static uint8_t b_rx[B_RX_MAX];
static uint8_t b_tx[64];
static uint8_t msg[ISOTP_MAX_MESSAGE];

static void setup(uint8_t bs, uint8_t st, uint16_t b_rx_size)
{
    isotp_config_t c;

    sim_bus_init(&bus, 1u);
    (void)memset(&c, 0, sizeof c);
    c.tx_id = A_TX;
    c.rx_id = B_TX;
    c.padding = 0xCCu;
    c.max_wait_frames = 3u;
    c.timeout_ms = 1000u;
    c.send = sim_bus_send;
    c.send_ctx = &bus;
    c.rx_buf = a_rx;
    c.rx_buf_size = (uint16_t)sizeof a_rx;
    c.tx_buf = a_tx;
    c.tx_buf_size = (uint16_t)sizeof a_tx;
    if (isotp_init(&a, &c) != ISOTP_OK) {
        abort();
    }
    c.tx_id = B_TX;
    c.rx_id = A_TX;
    c.block_size = bs;
    c.st_min = st;
    c.rx_buf = b_rx;
    c.rx_buf_size = b_rx_size;
    c.tx_buf = b_tx;
    c.tx_buf_size = (uint16_t)sizeof b_tx;
    if (isotp_init(&b, &c) != ISOTP_OK) {
        abort();
    }
}

static void check_links(void)
{
    FUZZ_ASSERT(a.tx_pos <= a.tx_len);
    FUZZ_ASSERT(a.tx_len <= a.cfg.tx_buf_size);
    FUZZ_ASSERT(b.rx_pos <= b.rx_len || b.rx_state == 0u);
    FUZZ_ASSERT(!b.rx_ready || (b.rx_len <= b.cfg.rx_buf_size));
    FUZZ_ASSERT((b.rx_state == 0u) || (b.rx_len <= b.cfg.rx_buf_size));
}

static void check_frame(const sim_frame_t *f)
{
    const uint32_t pci = (uint32_t)f->data[0] >> 4u;
    const uint32_t low = (uint32_t)f->data[0] & 0x0Fu;

    FUZZ_ASSERT(pci <= 3u);
    FUZZ_ASSERT((pci != 0u) || ((low >= 1u) && (low <= 7u)));               /* SF: 1-7 bytes */
    FUZZ_ASSERT((pci != 1u) || (((low << 8u) | f->data[1]) > 7u));           /* FF: more than a SF */
    FUZZ_ASSERT((pci != 3u) || (low <= 2u));                                 /* FC: CTS, WAIT, OVFLW */
}

static void command_mode(const uint8_t *data, size_t size)
{
    size_t pos = 1u;
    sim_frame_t f;

    setup((uint8_t)(data[0] >> 4u), (uint8_t)((data[0] >> 1u) & 0x07u), B_RX_MAX);
    while ((pos + 2u) <= size) {
        const uint8_t op = data[pos];
        const uint8_t arg = data[pos + 1u];
        uint8_t frame[ISOTP_CAN_DL];

        pos += 2u;
        (void)memset(frame, 0, sizeof frame);
        (void)memcpy(frame, &data[pos], ((size - pos) < ISOTP_CAN_DL) ? (size - pos) : ISOTP_CAN_DL);
        switch (op & 0x07u) {
        case 0u:
            isotp_on_can_frame(&b, ((op & 0x08u) != 0u) ? 0x7FFu : A_TX, frame, (uint8_t)(arg % 10u), bus.now);
            pos += ISOTP_CAN_DL;
            break;
        case 1u:
            isotp_on_can_frame(&a, B_TX, frame, (uint8_t)(arg % 10u), bus.now);
            pos += ISOTP_CAN_DL;
            break;
        case 2u:
            for (uint32_t i = 0u; i < arg; i++) {
                bus.now += 8u;
                isotp_poll(&a, bus.now);
                isotp_poll(&b, bus.now);
            }
            break;
        case 3u:
            (void)isotp_send(&a, msg, (uint16_t)((((uint32_t)arg << 4u) | ((uint32_t)op >> 4u)) + 1u), bus.now);
            break;
        case 4u:
            isotp_rx_release(&b);
            break;
        default:
            while (sim_bus_pop(&bus, &f)) {
                check_frame(&f);
                isotp_on_can_frame(&a, f.id, f.data, ISOTP_CAN_DL, bus.now);
                isotp_on_can_frame(&b, f.id, f.data, ISOTP_CAN_DL, bus.now);
            }
            break;
        }
        check_links();
        if (bus.q_count > (SIM_QUEUE - 600u)) {
            while (sim_bus_pop(&bus, &f)) {
                check_frame(&f);
            }
        }
    }
}

static void round_trip(const uint8_t *data, size_t size)
{
    const uint16_t len = (uint16_t)((((uint32_t)data[1] << 8u) | data[2]) % B_RX_MAX + 1u);
    size_t bit = 5u * 8u;
    bool dropped = false;
    bool sn_alias = false;
    uint32_t cf_run = 0u;
    sim_frame_t f;
    const uint8_t *rx;
    uint16_t rx_len = 0u;

    setup((uint8_t)(data[3] % 5u), (uint8_t)(data[4] % 3u), B_RX_MAX);
    for (uint32_t i = 0u; i < len; i++) {
        msg[i] = (uint8_t)(i * 13u + data[1]);
    }
    FUZZ_ASSERT(isotp_send(&a, msg, len, bus.now) == ISOTP_OK);
    for (uint32_t t = 0u; (t < 3000u) && (isotp_tx_busy(&a) || (b.rx_state != 0u) || (bus.q_count != 0u)); t++) {
        while (sim_bus_pop(&bus, &f)) {
            bool drop = false;
            check_frame(&f);
            FUZZ_ASSERT((f.id != B_TX) || ((f.data[0] >> 4u) == 3u)); /* the receiver only sends FC */
            if ((bit / 8u) < size) {
                drop = (((uint32_t)data[bit / 8u] >> (bit % 8u)) & 1u) != 0u;
                bit++;
            }
            dropped = dropped || drop;
            if ((f.id == A_TX) && ((f.data[0] >> 4u) == 2u)) {
                cf_run = drop ? (cf_run + 1u) : 0u;
                sn_alias = sn_alias || (cf_run >= 16u); /* the 4-bit SN wraps: loss is invisible */
            }
            if (!drop) {
                isotp_on_can_frame(&a, f.id, f.data, ISOTP_CAN_DL, bus.now);
                isotp_on_can_frame(&b, f.id, f.data, ISOTP_CAN_DL, bus.now);
            }
        }
        bus.now++;
        isotp_poll(&a, bus.now);
        isotp_poll(&b, bus.now);
        check_links();
    }
    FUZZ_ASSERT(!isotp_tx_busy(&a));
    rx = isotp_rx_get(&b, &rx_len);
    if (rx != NULL) {
        FUZZ_ASSERT(sn_alias || ((rx_len == len) && (memcmp(rx, msg, len) == 0)));
    }
    else {
        FUZZ_ASSERT(dropped); /* without loss every message arrives */
    }
}

/* Round trip of a 300-byte message with BS 2 and STmin 1 and no frame loss. */
size_t fuzz_seed_input(uint8_t *buf, size_t max)
{
    static const uint8_t seed[] = { 0x01u, 0x01u, 0x2Bu, 0x02u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
    const size_t n = (sizeof seed < max) ? sizeof seed : max;

    (void)memcpy(buf, seed, n);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    for (uint32_t i = 0u; i < sizeof msg; i++) {
        msg[i] = (uint8_t)i;
    }
    if (size < 5u) {
        return 0;
    }
    if ((data[0] & 1u) == 0u) {
        command_mode(data, size);
    }
    else {
        round_trip(data, size);
    }
    return 0;
}
