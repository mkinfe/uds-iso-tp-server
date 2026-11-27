#include "sim.h"

#include <string.h>

const uint8_t sim_secret[SIM_SECRET_LEN] = {
    0x3Bu, 0x91u, 0x0Cu, 0x5Eu, 0xA7u, 0x22u, 0xD4u, 0x6Fu, 0x18u, 0xE3u, 0x7Au, 0xC0u, 0x55u, 0x09u, 0xB2u, 0x4Du,
    0x8Eu, 0x61u, 0xF7u, 0x13u, 0x2Cu, 0x9Au, 0x46u, 0xDBu, 0x70u, 0x05u, 0xBEu, 0x37u, 0xE9u, 0x84u, 0x1Fu, 0x6Cu,
};

uint32_t sim_rand(uint32_t *state)
{
    uint32_t x = (*state != 0u) ? *state : 0x9E3779B9u;

    x ^= x << 13u;
    x ^= x >> 17u;
    x ^= x << 5u;
    *state = x;
    return x;
}

/* ------------------------------------------------------------------ flash / RNG */
static bool flash_range(uint32_t addr, uint32_t len, uint32_t *off)
{
    if ((addr < SIM_FLASH_BASE) || ((addr - SIM_FLASH_BASE) > SIM_FLASH_SIZE) ||
        (len > (SIM_FLASH_SIZE - (addr - SIM_FLASH_BASE)))) {
        return false;
    }
    *off = addr - SIM_FLASH_BASE;
    return true;
}

static bool hw_erase(void *ctx, uint32_t addr, uint32_t len)
{
    sim_hw_t *hw = (sim_hw_t *)ctx;
    uint32_t off;

    if (hw->fail_erase || !flash_range(addr, len, &off)) {
        return false;
    }
    (void)memset(&hw->mem[off], 0xFF, len);
    (void)memset(&hw->programmed[off], 0, len);
    hw->erase_count++;
    return true;
}

static bool hw_write(void *ctx, uint32_t addr, const uint8_t *data, uint32_t len)
{
    sim_hw_t *hw = (sim_hw_t *)ctx;
    uint32_t off;

    if (!flash_range(addr, len, &off)) {
        return false;
    }
    hw->write_count++;
    if (hw->fail_write) {
        hw->mem[off] = (uint8_t)~data[0]; /* half-written block */
        hw->programmed[off] = 1u;
        return false;
    }
    for (uint32_t i = 0u; i < len; i++) {
        if (hw->programmed[off + i] != 0u) {
            hw->violations++;
            return false;
        }
        hw->mem[off + i] = data[i];
        hw->programmed[off + i] = 1u;
    }
    return true;
}

static bool hw_read(void *ctx, uint32_t addr, uint8_t *data, uint32_t len)
{
    const sim_hw_t *hw = (const sim_hw_t *)ctx;
    uint32_t off;

    if (!flash_range(addr, len, &off)) {
        return false;
    }
    (void)memcpy(data, &hw->mem[off], len);
    return true;
}

static bool hw_random(void *ctx, uint8_t *buf, uint32_t len)
{
    sim_hw_t *hw = (sim_hw_t *)ctx;

    if (hw->fail_random) {
        return false;
    }
    for (uint32_t i = 0u; i < len; i++) {
        buf[i] = (uint8_t)(sim_rand(&hw->rng) >> 24u);
    }
    return true;
}

void sim_hw_init(sim_hw_t *hw, uint32_t seed)
{
    static const uint8_t vin[17] = { 'W', 'V', 'W', 'Z', 'Z', 'Z', '1', 'K', 'Z', 'A', 'W', '0', '0', '0', '0', '0', '1' };
    static const uint8_t serial[10] = { 'S', 'N', '2', '0', '2', '6', '0', '0', '4', '2' };

    (void)memset(hw, 0, sizeof *hw);
    (void)memset(hw->mem, 0xFF, sizeof hw->mem);
    hw->rng = seed;
    (void)memcpy(hw->did_vin, vin, sizeof vin);
    (void)memcpy(hw->did_serial, serial, sizeof serial);
    hw->did_sw[0] = 0x01u;
    hw->did_sw[1] = 0x02u;
    hw->did_sw[2] = 0x00u;
    hw->did_sw[3] = 0x07u;
    hw->dids[0] = (uds_did_t){ SIM_DID_VIN, 17u, UDS_DID_READ | UDS_DID_WRITE | UDS_DID_SECURED_WRITE, hw->did_vin };
    hw->dids[1] = (uds_did_t){ SIM_DID_SERIAL, 10u, UDS_DID_READ, hw->did_serial };
    hw->dids[2] = (uds_did_t){ SIM_DID_SW_VER, 4u, UDS_DID_READ, hw->did_sw };
    hw->dids[3] = (uds_did_t){ SIM_DID_CONFIG, 4u, UDS_DID_READ | UDS_DID_WRITE, hw->did_config };
}

void sim_hw_config(sim_hw_t *hw, uds_config_t *cfg)
{
    (void)memset(cfg, 0, sizeof *cfg);
    cfg->platform.erase = hw_erase;
    cfg->platform.write = hw_write;
    cfg->platform.read = hw_read;
    cfg->platform.random = hw_random;
    cfg->platform.ctx = hw;
    cfg->dids = hw->dids;
    cfg->did_count = 4u;
    cfg->mem_start = SIM_FLASH_BASE;
    cfg->mem_size = SIM_FLASH_SIZE;
    cfg->secret = sim_secret;
    cfg->secret_len = SIM_SECRET_LEN;
    cfg->max_attempts = 3u;
    cfg->security_delay_ms = SIM_SEC_DELAY;
    cfg->s3_timeout_ms = SIM_S3_MS;
}

/* ------------------------------------------------------------------ CAN bus */
void sim_bus_init(sim_bus_t *bus, uint32_t seed)
{
    (void)memset(bus, 0, sizeof *bus);
    bus->rng = seed;
}

bool sim_bus_send(void *ctx, uint32_t id, const uint8_t data[ISOTP_CAN_DL])
{
    sim_bus_t *bus = (sim_bus_t *)ctx;
    sim_frame_t *f;

    if (bus->fail_send || (bus->q_count >= SIM_QUEUE)) {
        return false;
    }
    if ((bus->drop_nth != 0u) && (id == bus->drop_id)) {
        bus->drop_seen++;
        if (bus->drop_seen == bus->drop_nth) {
            bus->drop_nth = 0u;
            bus->dropped++;
            return true; /* lost on the wire */
        }
    }
    if ((bus->drop_permille != 0u) && ((sim_rand(&bus->rng) % 1000u) < bus->drop_permille)) {
        bus->dropped++;
        return true;
    }
    f = &bus->q[(bus->q_head + bus->q_count) % SIM_QUEUE];
    f->id = id;
    f->t = bus->now;
    (void)memcpy(f->data, data, ISOTP_CAN_DL);
    bus->q_count++;
    if (bus->log_count < SIM_LOG) {
        bus->log[bus->log_count] = *f;
        bus->log_count++;
    }
    return true;
}

bool sim_bus_pop(sim_bus_t *bus, sim_frame_t *out)
{
    if (bus->q_count == 0u) {
        return false;
    }
    *out = bus->q[bus->q_head];
    bus->q_head = (bus->q_head + 1u) % SIM_QUEUE;
    bus->q_count--;
    return true;
}

void sim_bus_drop_nth(sim_bus_t *bus, uint32_t id, uint32_t nth)
{
    bus->drop_id = id;
    bus->drop_nth = nth;
    bus->drop_seen = 0u;
}

uint32_t sim_bus_count(const sim_bus_t *bus, uint32_t id)
{
    uint32_t n = 0u;

    for (uint32_t i = 0u; i < bus->log_count; i++) {
        if (bus->log[i].id == id) {
            n++;
        }
    }
    return n;
}

/* ------------------------------------------------------------------ ECU + tester */
static bool node_start(sim_t *sim)
{
    uds_node_config_t cfg;

    uds_node_default_config(&cfg);
    cfg.send = sim_bus_send;
    cfg.send_ctx = &sim->bus;
    sim_hw_config(&sim->hw, &cfg.uds);
    return uds_node_init(&sim->node, &cfg, sim->bus.now);
}

bool sim_init(sim_t *sim, uint32_t seed)
{
    isotp_config_t tp;

    (void)memset(sim, 0, sizeof *sim);
    sim_bus_init(&sim->bus, seed);
    sim_hw_init(&sim->hw, seed ^ 0xA5A5A5A5u);
    (void)memset(&tp, 0, sizeof tp);
    tp.tx_id = UDS_NODE_PHYS_RX_ID;
    tp.rx_id = UDS_NODE_TX_ID;
    tp.block_size = 4u; /* makes the ECU wait for flow control inside long responses */
    tp.st_min = 0u;
    tp.padding = 0xAAu;
    tp.max_wait_frames = 10u;
    tp.timeout_ms = 1000u;
    tp.send = sim_bus_send;
    tp.send_ctx = &sim->bus;
    tp.rx_buf = sim->t_rx;
    tp.rx_buf_size = (uint16_t)sizeof sim->t_rx;
    tp.tx_buf = sim->t_tx;
    tp.tx_buf_size = (uint16_t)sizeof sim->t_tx;
    return (isotp_init(&sim->tester, &tp) == ISOTP_OK) && node_start(sim);
}

void sim_step(sim_t *sim)
{
    static const uint8_t tester_present[ISOTP_CAN_DL] = { 0x02u, 0x3Eu, 0x80u, 0xAAu, 0xAAu, 0xAAu, 0xAAu, 0xAAu };
    sim_frame_t f;

    if ((sim->tester_present_ms != 0u) && ((sim->bus.now - sim->tester_present_last) >= sim->tester_present_ms)) {
        sim->tester_present_last = sim->bus.now;
        (void)sim_bus_send(&sim->bus, UDS_NODE_FUNC_RX_ID, tester_present);
    }
    while (sim_bus_pop(&sim->bus, &f)) {
        uds_node_on_can_frame(&sim->node, f.id, f.data, ISOTP_CAN_DL, sim->bus.now);
        isotp_on_can_frame(&sim->tester, f.id, f.data, ISOTP_CAN_DL, sim->bus.now);
    }
    sim->bus.now++;
    uds_node_poll(&sim->node, sim->bus.now);
    isotp_poll(&sim->tester, sim->bus.now);
    if (uds_node_take_reset(&sim->node) != 0u) {
        sim->resets++;
        (void)node_start(sim); /* RAM state is lost, flash keeps its content */
    }
}

void sim_run(sim_t *sim, uint32_t ms)
{
    for (uint32_t i = 0u; i < ms; i++) {
        sim_step(sim);
    }
}

static uint16_t wait_response(sim_t *sim, uint8_t *resp, uint16_t cap, uint32_t timeout_ms)
{
    for (uint32_t i = 0u; i < timeout_ms; i++) {
        const uint8_t *msg;
        uint16_t len = 0u;

        sim_step(sim);
        msg = isotp_rx_get(&sim->tester, &len);
        if (msg != NULL) {
            if (len > cap) {
                len = cap;
            }
            (void)memcpy(resp, msg, len);
            isotp_rx_release(&sim->tester);
            return len;
        }
    }
    return 0u;
}

uint16_t sim_request(sim_t *sim, const uint8_t *req, uint16_t len, uint8_t *resp, uint16_t cap, uint32_t timeout_ms)
{
    isotp_rx_release(&sim->tester);
    if (isotp_send(&sim->tester, req, len, sim->bus.now) != ISOTP_OK) {
        return 0u;
    }
    return wait_response(sim, resp, cap, timeout_ms);
}

uint16_t sim_functional(sim_t *sim, const uint8_t *req, uint8_t len, uint8_t *resp, uint16_t cap, uint32_t timeout_ms)
{
    uint8_t f[ISOTP_CAN_DL];

    if ((len == 0u) || (len > 7u)) {
        return 0u;
    }
    (void)memset(f, 0xAA, sizeof f);
    f[0] = len;
    (void)memcpy(&f[1], req, len);
    isotp_rx_release(&sim->tester);
    (void)sim_bus_send(&sim->bus, UDS_NODE_FUNC_RX_ID, f);
    return wait_response(sim, resp, cap, timeout_ms);
}
