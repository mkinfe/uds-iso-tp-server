/**
 * @file    uds_node.h
 * @brief   UDS server on ISO-TP: one physical link plus functional (broadcast) single frames.
 *
 * Feed every received CAN frame to uds_node_on_can_frame() and call uds_node_poll() at least
 * every millisecond. One request is served at a time; the next physical request is not taken
 * from ISO-TP before the previous response has been sent.
 */
#ifndef UDS_NODE_H
#define UDS_NODE_H

#include <stdbool.h>
#include <stdint.h>

#include "uds/isotp.h"
#include "uds/uds_server.h"

#ifdef __cplusplus
extern "C" {
#endif

#define UDS_NODE_BUF_SIZE     512u
#define UDS_NODE_PHYS_RX_ID   0x7E0u
#define UDS_NODE_TX_ID        0x7E8u
#define UDS_NODE_FUNC_RX_ID   0x7DFu

typedef struct {
    uint32_t phys_rx_id;
    uint32_t func_rx_id;
    uint32_t tx_id;
    isotp_can_send_t send;
    void *send_ctx;
    uds_config_t uds;
} uds_node_config_t;

typedef struct {
    isotp_link_t link;
    uds_server_t server;
    uint32_t func_rx_id;
    bool func_pending;
    uint8_t func_len;
    uint8_t func_req[ISOTP_CAN_DL - 1u];
    uint8_t rx_buf[UDS_NODE_BUF_SIZE];
    uint8_t tx_buf[UDS_NODE_BUF_SIZE];
    uint8_t resp[UDS_NODE_BUF_SIZE];
} uds_node_t;

/** Fills phys/func/tx ids and the ISO-TP defaults; the caller sets send, send_ctx and uds. */
void uds_node_default_config(uds_node_config_t *cfg);

bool uds_node_init(uds_node_t *node, const uds_node_config_t *cfg, uint32_t now_ms);

void uds_node_on_can_frame(uds_node_t *node, uint32_t can_id, const uint8_t *data, uint8_t dlc, uint32_t now_ms);

void uds_node_poll(uds_node_t *node, uint32_t now_ms);

/** Reset requested by ECUReset, returned once its response has left the node (0 = none). */
uint8_t uds_node_take_reset(uds_node_t *node);

#ifdef __cplusplus
}
#endif

#endif /* UDS_NODE_H */
