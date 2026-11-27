#include "uds/uds_node.h"

#include <string.h>

#define NODE_BLOCK_SIZE  0u
#define NODE_ST_MIN      0u
#define NODE_PADDING     0xCCu
#define NODE_MAX_WAIT    10u
#define NODE_TIMEOUT_MS  1000u

void uds_node_default_config(uds_node_config_t *cfg)
{
    if (cfg != NULL) {
        (void)memset(cfg, 0, sizeof *cfg);
        cfg->phys_rx_id = UDS_NODE_PHYS_RX_ID;
        cfg->func_rx_id = UDS_NODE_FUNC_RX_ID;
        cfg->tx_id = UDS_NODE_TX_ID;
    }
}

bool uds_node_init(uds_node_t *node, const uds_node_config_t *cfg, uint32_t now_ms)
{
    isotp_config_t tp;

    if ((node == NULL) || (cfg == NULL) || (cfg->func_rx_id == cfg->phys_rx_id) || (cfg->func_rx_id == cfg->tx_id)) {
        return false;
    }
    (void)memset(node, 0, sizeof *node);
    (void)memset(&tp, 0, sizeof tp);
    tp.tx_id = cfg->tx_id;
    tp.rx_id = cfg->phys_rx_id;
    tp.block_size = NODE_BLOCK_SIZE;
    tp.st_min = NODE_ST_MIN;
    tp.padding = NODE_PADDING;
    tp.max_wait_frames = NODE_MAX_WAIT;
    tp.timeout_ms = NODE_TIMEOUT_MS;
    tp.send = cfg->send;
    tp.send_ctx = cfg->send_ctx;
    tp.rx_buf = node->rx_buf;
    tp.rx_buf_size = (uint16_t)sizeof node->rx_buf;
    tp.tx_buf = node->tx_buf;
    tp.tx_buf_size = (uint16_t)sizeof node->tx_buf;
    if (isotp_init(&node->link, &tp) != ISOTP_OK) {
        return false;
    }
    node->func_rx_id = cfg->func_rx_id;
    return uds_server_init(&node->server, &cfg->uds, now_ms);
}

void uds_node_on_can_frame(uds_node_t *node, uint32_t can_id, const uint8_t *data, uint8_t dlc, uint32_t now_ms)
{
    uint32_t len;

    if ((node == NULL) || (data == NULL) || (dlc == 0u) || (dlc > ISOTP_CAN_DL)) {
        return;
    }
    if (can_id != node->func_rx_id) {
        isotp_on_can_frame(&node->link, can_id, data, dlc, now_ms);
        return;
    }
    /* functional requests are single frames only (ISO 15765-2) */
    len = (uint32_t)data[0] & 0x0Fu;
    if ((((uint32_t)data[0] >> 4u) != 0u) || (len == 0u) || ((len + 1u) > dlc) || node->func_pending) {
        return;
    }
    (void)memcpy(node->func_req, &data[1], len);
    node->func_len = (uint8_t)len;
    node->func_pending = true;
}

static void respond(uds_node_t *node, uint16_t len, uint32_t now_ms)
{
    if (len != 0u) {
        (void)isotp_send(&node->link, node->resp, len, now_ms);
    }
}

void uds_node_poll(uds_node_t *node, uint32_t now_ms)
{
    const uint8_t *req;
    uint16_t len = 0u;

    if (node == NULL) {
        return;
    }
    isotp_poll(&node->link, now_ms);
    uds_server_poll(&node->server, now_ms);
    if (isotp_tx_busy(&node->link)) {
        return;
    }
    req = isotp_rx_get(&node->link, &len);
    if (req != NULL) {
        respond(node, uds_server_process(&node->server, req, len, false, now_ms, node->resp, (uint16_t)sizeof node->resp),
                now_ms);
        isotp_rx_release(&node->link);
    }
    else if (node->func_pending) {
        respond(node, uds_server_process(&node->server, node->func_req, node->func_len, true, now_ms, node->resp,
                                         (uint16_t)sizeof node->resp),
                now_ms);
        node->func_pending = false;
    }
    else {
        /* nothing to do */
    }
}

uint8_t uds_node_take_reset(uds_node_t *node)
{
    if ((node == NULL) || isotp_tx_busy(&node->link)) {
        return 0u;
    }
    return uds_server_take_reset(&node->server);
}
