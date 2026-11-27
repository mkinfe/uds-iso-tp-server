/*
 * UDS server on a Linux SocketCAN interface (e.g. a virtual vcan0), with RAM as "flash".
 *
 *   sudo modprobe vcan && sudo ip link add dev vcan0 type vcan && sudo ip link set up vcan0
 *   ./uds_ecu_socketcan vcan0
 *   # in another shell (can-utils, kernel ISO-TP module):
 *   isotprecv -s 7E0 -d 7E8 vcan0 &
 *   echo "22 F1 90" | isotpsend -s 7E0 -d 7E8 -p CC vcan0
 *
 * The secret below is a demo value; a real ECU keeps it in protected storage.
 */
#define _DEFAULT_SOURCE
#include <linux/can.h>
#include <linux/can/raw.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "uds/uds_node.h"

#define MEM_BASE 0x00010000u
#define MEM_SIZE 0x10000u

static uint8_t memory[MEM_SIZE];
static uint8_t did_vin[18] = "DEMO0000000000001"; /* 17 bytes + terminator, which is not exposed */
static uint8_t did_sw[4] = { 1u, 0u, 0u, 0u };
static const uint8_t secret[] = "demo-secret-do-not-use-in-a-car";

static uint32_t now_ms(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)((uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u);
}

static bool can_send(void *ctx, uint32_t id, const uint8_t data[ISOTP_CAN_DL])
{
    struct can_frame f;

    (void)memset(&f, 0, sizeof f);
    f.can_id = id;
    f.can_dlc = ISOTP_CAN_DL;
    (void)memcpy(f.data, data, ISOTP_CAN_DL);
    return write(*(int *)ctx, &f, sizeof f) == (ssize_t)sizeof f;
}

static bool in_memory(uint32_t addr, uint32_t len)
{
    return (addr >= MEM_BASE) && ((addr - MEM_BASE) <= MEM_SIZE) && (len <= (MEM_SIZE - (addr - MEM_BASE)));
}

static bool mem_erase(void *ctx, uint32_t addr, uint32_t len)
{
    (void)ctx;
    if (!in_memory(addr, len)) {
        return false;
    }
    (void)memset(&memory[addr - MEM_BASE], 0xFF, len);
    return true;
}

static bool mem_write(void *ctx, uint32_t addr, const uint8_t *data, uint32_t len)
{
    (void)ctx;
    if (!in_memory(addr, len)) {
        return false;
    }
    (void)memcpy(&memory[addr - MEM_BASE], data, len);
    return true;
}

static bool mem_read(void *ctx, uint32_t addr, uint8_t *data, uint32_t len)
{
    (void)ctx;
    if (!in_memory(addr, len)) {
        return false;
    }
    (void)memcpy(data, &memory[addr - MEM_BASE], len);
    return true;
}

static bool rng(void *ctx, uint8_t *buf, uint32_t len)
{
    (void)ctx;
    return getrandom(buf, len, 0) == (ssize_t)len;
}

int main(int argc, char **argv)
{
    static uds_node_t node;
    static const uds_did_t dids[] = {
        { 0xF190u, 17u, UDS_DID_READ | UDS_DID_WRITE | UDS_DID_SECURED_WRITE, did_vin },
        { 0xF195u, 4u, UDS_DID_READ, did_sw },
    };
    struct sockaddr_can addr;
    struct ifreq ifr;
    uds_node_config_t cfg;
    int s;

    if (argc != 2) {
        (void)fprintf(stderr, "usage: %s <can-interface>\n", argv[0]);
        return 2;
    }
    s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    (void)memset(&ifr, 0, sizeof ifr);
    (void)snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", argv[1]);
    if ((s < 0) || (ioctl(s, SIOCGIFINDEX, &ifr) < 0)) {
        perror("socket");
        return 1;
    }
    (void)memset(&addr, 0, sizeof addr);
    addr.can_family = AF_CAN;
    addr.can_ifindex = ifr.ifr_ifindex;
    if (bind(s, (struct sockaddr *)&addr, sizeof addr) < 0) {
        perror("bind");
        return 1;
    }

    uds_node_default_config(&cfg);
    cfg.send = can_send;
    cfg.send_ctx = &s;
    cfg.uds.platform = (uds_platform_t){ mem_erase, mem_write, mem_read, rng, NULL };
    cfg.uds.dids = dids;
    cfg.uds.did_count = 2u;
    cfg.uds.mem_start = MEM_BASE;
    cfg.uds.mem_size = MEM_SIZE;
    cfg.uds.secret = secret;
    cfg.uds.secret_len = (uint16_t)(sizeof secret - 1u);
    cfg.uds.max_attempts = 3u;
    cfg.uds.security_delay_ms = 10000u;
    cfg.uds.s3_timeout_ms = 5000u;
    if (!uds_node_init(&node, &cfg, now_ms())) {
        (void)fprintf(stderr, "invalid configuration\n");
        return 1;
    }
    printf("UDS server on %s: physical 0x%03X, functional 0x%03X, response 0x%03X\n", argv[1], cfg.phys_rx_id,
           cfg.func_rx_id, cfg.tx_id);
    for (;;) {
        struct pollfd p = { s, POLLIN, 0 };
        struct can_frame f;

        if ((poll(&p, 1, 1) > 0) && (read(s, &f, sizeof f) == (ssize_t)sizeof f) &&
            ((f.can_id & (CAN_EFF_FLAG | CAN_RTR_FLAG | CAN_ERR_FLAG)) == 0u)) {
            uds_node_on_can_frame(&node, f.can_id & CAN_SFF_MASK, f.data, f.can_dlc, now_ms());
        }
        uds_node_poll(&node, now_ms());
        if (uds_node_take_reset(&node) != 0u) {
            printf("ECU reset requested\n");
            (void)uds_node_init(&node, &cfg, now_ms());
        }
    }
}
