/*
 * Host simulation for the tests: a CAN bus with fault injection, a flash that rejects
 * programming a byte twice without an erase, a seeded RNG, and a complete ECU + tester system.
 */
#ifndef SIM_H
#define SIM_H

#include <stdbool.h>
#include <stdint.h>

#include "uds/isotp.h"
#include "uds/uds_node.h"
#include "uds/uds_server.h"

#define SIM_FLASH_BASE  0x00010000u
#define SIM_FLASH_SIZE  0x8000u
#define SIM_QUEUE       2048u
#define SIM_LOG         8192u
#define SIM_SECRET_LEN  32u
#define SIM_SEC_DELAY   1000u
#define SIM_S3_MS       5000u

#define SIM_DID_VIN     0xF190u /* 17 bytes, write needs security */
#define SIM_DID_SERIAL  0xF18Cu /* 10 bytes, read only */
#define SIM_DID_SW_VER  0xF195u /* 4 bytes, read only */
#define SIM_DID_CONFIG  0x0100u /* 4 bytes, read/write */

extern const uint8_t sim_secret[SIM_SECRET_LEN];

uint32_t sim_rand(uint32_t *state);

/* ---- flash + RNG behind uds_platform_t */
typedef struct {
    uint8_t mem[SIM_FLASH_SIZE];
    uint8_t programmed[SIM_FLASH_SIZE];
    uint32_t erase_count;
    uint32_t write_count;
    uint32_t violations;   /* writes to bytes already programmed since the last erase */
    bool fail_erase;
    bool fail_write;
    bool fail_random;
    uint32_t rng;
    uint8_t did_vin[17];
    uint8_t did_serial[10];
    uint8_t did_sw[4];
    uint8_t did_config[4];
    uds_did_t dids[4];
} sim_hw_t;

void sim_hw_init(sim_hw_t *hw, uint32_t seed);
void sim_hw_config(sim_hw_t *hw, uds_config_t *cfg);

/* ---- CAN bus */
typedef struct {
    uint32_t id;
    uint32_t t;
    uint8_t data[ISOTP_CAN_DL];
} sim_frame_t;

typedef struct {
    sim_frame_t q[SIM_QUEUE];
    uint32_t q_head;
    uint32_t q_count;
    sim_frame_t log[SIM_LOG];
    uint32_t log_count;
    uint32_t now;
    uint32_t drop_id;
    uint32_t drop_nth;     /* drop the nth frame (1-based) with drop_id; 0 = off */
    uint32_t drop_seen;
    uint32_t drop_permille;
    uint32_t rng;
    uint32_t dropped;
    bool fail_send;
} sim_bus_t;

void sim_bus_init(sim_bus_t *bus, uint32_t seed);
bool sim_bus_send(void *ctx, uint32_t id, const uint8_t data[ISOTP_CAN_DL]);
bool sim_bus_pop(sim_bus_t *bus, sim_frame_t *out);
void sim_bus_drop_nth(sim_bus_t *bus, uint32_t id, uint32_t nth);
uint32_t sim_bus_count(const sim_bus_t *bus, uint32_t id);

/* ---- ECU node + tester on one bus */
typedef struct {
    sim_bus_t bus;
    sim_hw_t hw;
    uds_node_t node;
    isotp_link_t tester;
    uint8_t t_rx[ISOTP_MAX_MESSAGE];
    uint8_t t_tx[ISOTP_MAX_MESSAGE];
    uint32_t resets;
    uint32_t tester_present_ms; /* period of functional 3E 80 from the tester; 0 = off */
    uint32_t tester_present_last;
} sim_t;

bool sim_init(sim_t *sim, uint32_t seed);
void sim_step(sim_t *sim);
void sim_run(sim_t *sim, uint32_t ms);
/* Sends a physical request and waits for the response (0 = none within timeout_ms). */
uint16_t sim_request(sim_t *sim, const uint8_t *req, uint16_t len, uint8_t *resp, uint16_t cap, uint32_t timeout_ms);
/* Sends a functional single frame and waits for a response (0 = none). */
uint16_t sim_functional(sim_t *sim, const uint8_t *req, uint8_t len, uint8_t *resp, uint16_t cap, uint32_t timeout_ms);

#endif /* SIM_H */
