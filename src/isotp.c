#include "uds/isotp.h"

#include <string.h>

enum { TX_IDLE = 0, TX_WAIT_FC, TX_SENDING };
enum { RX_IDLE = 0, RX_RECEIVING };

#define PCI_SF   0x0u
#define PCI_FF   0x1u
#define PCI_CF   0x2u
#define PCI_FC   0x3u
#define FS_CTS   0x0u
#define FS_WAIT  0x1u
#define FS_OVFLW 0x2u
#define SF_MAX   7u
#define FF_DATA  6u
#define CF_DATA  7u

static bool elapsed(uint32_t now, uint32_t since, uint32_t ms)
{
    return (uint32_t)(now - since) >= ms;
}

/* true when `at` is not in the future (wrap-safe) */
static bool due(uint32_t now, uint32_t at)
{
    return (uint32_t)(now - at) < 0x80000000u;
}

static bool st_min_valid(uint8_t st)
{
    return (st <= 0x7Fu) || ((st >= 0xF1u) && (st <= 0xF9u));
}

static uint32_t st_min_ms(uint8_t st)
{
    if (st <= 0x7Fu) {
        return st;
    }
    if ((st >= 0xF1u) && (st <= 0xF9u)) {
        return 1u; /* 100-900 us: this implementation has 1 ms resolution */
    }
    return 0x7Fu; /* reserved values: ISO 15765-2 says use the maximum */
}

static bool send_frame(const isotp_link_t *link, uint8_t frame[ISOTP_CAN_DL], uint32_t used)
{
    (void)memset(&frame[used], link->cfg.padding, ISOTP_CAN_DL - used);
    return link->cfg.send(link->cfg.send_ctx, link->cfg.tx_id, frame);
}

static bool send_fc(const isotp_link_t *link, uint32_t flow_status)
{
    uint8_t f[ISOTP_CAN_DL];

    f[0] = (uint8_t)((PCI_FC << 4u) | flow_status);
    f[1] = link->cfg.block_size;
    f[2] = link->cfg.st_min;
    return send_frame(link, f, 3u);
}

static void tx_end(isotp_link_t *link, isotp_result_t result)
{
    link->tx_state = TX_IDLE;
    link->last_tx_result = result;
    if (result != ISOTP_RESULT_NONE) {
        link->tx_errors++;
    }
}

static void rx_fail(isotp_link_t *link, isotp_result_t result)
{
    link->rx_state = RX_IDLE;
    link->last_rx_result = result;
    link->rx_errors++;
}

static void tx_pump(isotp_link_t *link, uint32_t now_ms)
{
    while ((link->tx_state == TX_SENDING) && due(now_ms, link->tx_next)) {
        uint8_t f[ISOTP_CAN_DL];
        uint32_t n = (uint32_t)link->tx_len - (uint32_t)link->tx_pos;

        if (n > CF_DATA) {
            n = CF_DATA;
        }
        f[0] = (uint8_t)((PCI_CF << 4u) | (uint32_t)link->tx_sn);
        (void)memcpy(&f[1], &link->cfg.tx_buf[link->tx_pos], n);
        if (!send_frame(link, f, 1u + n)) {
            tx_end(link, ISOTP_RESULT_SEND_FAILED);
            return;
        }
        link->tx_pos = (uint16_t)(link->tx_pos + n);
        link->tx_sn = (uint8_t)(((uint32_t)link->tx_sn + 1u) & 0x0Fu);
        if (link->tx_pos >= link->tx_len) {
            tx_end(link, ISOTP_RESULT_NONE);
            return;
        }
        if (link->tx_bs != 0u) {
            link->tx_block_count++;
            if (link->tx_block_count >= link->tx_bs) {
                link->tx_state = TX_WAIT_FC;
                link->tx_timer = now_ms;
                link->tx_wait_count = 0u;
                return;
            }
        }
        link->tx_next = now_ms + link->tx_st_ms;
        if (link->tx_st_ms != 0u) {
            return;
        }
    }
}

static void rx_single(isotp_link_t *link, const uint8_t *data, uint8_t dlc)
{
    const uint32_t len = (uint32_t)data[0] & 0x0Fu;

    if ((len == 0u) || (len > SF_MAX) || ((len + 1u) > dlc) || link->rx_ready || (len > link->cfg.rx_buf_size)) {
        return;
    }
    if (link->rx_state == RX_RECEIVING) {
        rx_fail(link, ISOTP_RESULT_UNEXP_PDU);
    }
    (void)memcpy(link->cfg.rx_buf, &data[1], len);
    link->rx_len = (uint16_t)len;
    link->rx_ready = true;
    link->last_rx_result = ISOTP_RESULT_NONE;
}

static void rx_first(isotp_link_t *link, const uint8_t *data, uint8_t dlc, uint32_t now_ms)
{
    uint32_t len;

    if (dlc < ISOTP_CAN_DL) {
        return;
    }
    len = (((uint32_t)data[0] & 0x0Fu) << 8u) | (uint32_t)data[1];
    if (len <= SF_MAX) {
        return;
    }
    if (link->rx_state == RX_RECEIVING) {
        rx_fail(link, ISOTP_RESULT_UNEXP_PDU);
    }
    if (link->rx_ready || (len > link->cfg.rx_buf_size)) {
        (void)send_fc(link, FS_OVFLW);
        link->last_rx_result = ISOTP_RESULT_OVERFLOW;
        link->rx_errors++;
        return;
    }
    (void)memcpy(link->cfg.rx_buf, &data[2], FF_DATA);
    link->rx_len = (uint16_t)len;
    link->rx_pos = FF_DATA;
    link->rx_sn = 1u;
    link->rx_block_count = 0u;
    link->rx_state = RX_RECEIVING;
    link->rx_timer = now_ms;
    if (!send_fc(link, FS_CTS)) {
        rx_fail(link, ISOTP_RESULT_SEND_FAILED);
    }
}

static void rx_consecutive(isotp_link_t *link, const uint8_t *data, uint8_t dlc, uint32_t now_ms)
{
    uint32_t n;

    if (link->rx_state != RX_RECEIVING) {
        return;
    }
    if (((uint32_t)data[0] & 0x0Fu) != link->rx_sn) {
        rx_fail(link, ISOTP_RESULT_WRONG_SN);
        return;
    }
    n = (uint32_t)link->rx_len - (uint32_t)link->rx_pos;
    if (n > CF_DATA) {
        n = CF_DATA;
    }
    if ((n + 1u) > dlc) {
        return;
    }
    (void)memcpy(&link->cfg.rx_buf[link->rx_pos], &data[1], n);
    link->rx_pos = (uint16_t)(link->rx_pos + n);
    link->rx_sn = (uint8_t)(((uint32_t)link->rx_sn + 1u) & 0x0Fu);
    link->rx_timer = now_ms;
    if (link->rx_pos >= link->rx_len) {
        link->rx_state = RX_IDLE;
        link->rx_ready = true;
        link->last_rx_result = ISOTP_RESULT_NONE;
        return;
    }
    if (link->cfg.block_size != 0u) {
        link->rx_block_count++;
        if (link->rx_block_count >= link->cfg.block_size) {
            link->rx_block_count = 0u;
            if (!send_fc(link, FS_CTS)) {
                rx_fail(link, ISOTP_RESULT_SEND_FAILED);
            }
        }
    }
}

static void rx_flow_control(isotp_link_t *link, const uint8_t *data, uint8_t dlc, uint32_t now_ms)
{
    if ((link->tx_state != TX_WAIT_FC) || (dlc < 3u)) {
        return;
    }
    switch ((uint32_t)data[0] & 0x0Fu) {
    case FS_CTS:
        link->tx_bs = data[1];
        link->tx_st_ms = st_min_ms(data[2]);
        link->tx_block_count = 0u;
        link->tx_state = TX_SENDING;
        link->tx_next = now_ms;
        tx_pump(link, now_ms);
        break;
    case FS_WAIT:
        link->tx_wait_count++;
        if (link->tx_wait_count > link->cfg.max_wait_frames) {
            tx_end(link, ISOTP_RESULT_WFT_OVRN);
        }
        else {
            link->tx_timer = now_ms;
        }
        break;
    case FS_OVFLW:
        tx_end(link, ISOTP_RESULT_OVERFLOW);
        break;
    default:
        tx_end(link, ISOTP_RESULT_INVALID_FS);
        break;
    }
}

isotp_status_t isotp_init(isotp_link_t *link, const isotp_config_t *cfg)
{
    if ((link == NULL) || (cfg == NULL) || (cfg->send == NULL) || (cfg->rx_buf == NULL) || (cfg->tx_buf == NULL) ||
        (cfg->rx_buf_size == 0u) || (cfg->tx_buf_size == 0u) || (cfg->tx_id == cfg->rx_id) ||
        (cfg->tx_id > ISOTP_CAN_ID_MAX) || (cfg->rx_id > ISOTP_CAN_ID_MAX) || !st_min_valid(cfg->st_min) ||
        (cfg->timeout_ms == 0u)) {
        return ISOTP_ERR_PARAM;
    }
    (void)memset(link, 0, sizeof *link);
    link->cfg = *cfg;
    return ISOTP_OK;
}

isotp_status_t isotp_send(isotp_link_t *link, const uint8_t *data, uint16_t len, uint32_t now_ms)
{
    uint8_t f[ISOTP_CAN_DL];

    if ((link == NULL) || (data == NULL) || (len == 0u) || (len > ISOTP_MAX_MESSAGE) || (len > link->cfg.tx_buf_size)) {
        return ISOTP_ERR_PARAM;
    }
    if (link->tx_state != TX_IDLE) {
        return ISOTP_ERR_BUSY;
    }
    if (len <= SF_MAX) {
        f[0] = (uint8_t)((PCI_SF << 4u) | (uint32_t)len);
        (void)memcpy(&f[1], data, len);
        if (!send_frame(link, f, 1u + (uint32_t)len)) {
            tx_end(link, ISOTP_RESULT_SEND_FAILED);
            return ISOTP_ERR_SEND;
        }
        link->last_tx_result = ISOTP_RESULT_NONE;
        return ISOTP_OK;
    }
    (void)memcpy(link->cfg.tx_buf, data, len);
    f[0] = (uint8_t)((PCI_FF << 4u) | ((uint32_t)len >> 8u));
    f[1] = (uint8_t)((uint32_t)len & 0xFFu);
    (void)memcpy(&f[2], data, FF_DATA);
    if (!send_frame(link, f, ISOTP_CAN_DL)) {
        tx_end(link, ISOTP_RESULT_SEND_FAILED);
        return ISOTP_ERR_SEND;
    }
    link->tx_len = len;
    link->tx_pos = FF_DATA;
    link->tx_sn = 1u;
    link->tx_wait_count = 0u;
    link->tx_state = TX_WAIT_FC;
    link->tx_timer = now_ms;
    return ISOTP_OK;
}

void isotp_on_can_frame(isotp_link_t *link, uint32_t can_id, const uint8_t *data, uint8_t dlc, uint32_t now_ms)
{
    if ((link == NULL) || (data == NULL) || (can_id != link->cfg.rx_id) || (dlc == 0u) || (dlc > ISOTP_CAN_DL)) {
        return;
    }
    switch ((uint32_t)data[0] >> 4u) {
    case PCI_SF:
        rx_single(link, data, dlc);
        break;
    case PCI_FF:
        rx_first(link, data, dlc, now_ms);
        break;
    case PCI_CF:
        rx_consecutive(link, data, dlc, now_ms);
        break;
    case PCI_FC:
        rx_flow_control(link, data, dlc, now_ms);
        break;
    default:
        break; /* reserved PCI types are ignored */
    }
}

void isotp_poll(isotp_link_t *link, uint32_t now_ms)
{
    if (link == NULL) {
        return;
    }
    if ((link->tx_state == TX_WAIT_FC) && elapsed(now_ms, link->tx_timer, link->cfg.timeout_ms)) {
        tx_end(link, ISOTP_RESULT_TIMEOUT_BS);
    }
    tx_pump(link, now_ms);
    if ((link->rx_state == RX_RECEIVING) && elapsed(now_ms, link->rx_timer, link->cfg.timeout_ms)) {
        rx_fail(link, ISOTP_RESULT_TIMEOUT_CR);
    }
}

bool isotp_tx_busy(const isotp_link_t *link)
{
    return (link != NULL) && (link->tx_state != TX_IDLE);
}

const uint8_t *isotp_rx_get(const isotp_link_t *link, uint16_t *len)
{
    if ((link == NULL) || !link->rx_ready) {
        return NULL;
    }
    if (len != NULL) {
        *len = link->rx_len;
    }
    return link->cfg.rx_buf;
}

void isotp_rx_release(isotp_link_t *link)
{
    if (link != NULL) {
        link->rx_ready = false;
    }
}
