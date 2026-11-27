/**
 * @file    isotp.h
 * @brief   ISO 15765-2 (ISO-TP) transport over classic CAN, normal addressing, 8-byte frames.
 *
 * Segments messages of up to 4095 bytes into single / first / consecutive frames and handles
 * flow control (block size, STmin, wait frames) and the N_Bs / N_Cr timeouts. One link is one
 * pair of CAN identifiers; it can send and receive at the same time. No dynamic memory, no
 * threads: the application feeds received frames in and calls isotp_poll() regularly.
 */
#ifndef UDS_ISOTP_H
#define UDS_ISOTP_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ISOTP_CAN_DL       8u
#define ISOTP_MAX_MESSAGE  4095u
#define ISOTP_CAN_ID_MAX   0x1FFFFFFFu

/** Sends one CAN frame of ISOTP_CAN_DL bytes; returns false when it could not be queued. */
typedef bool (*isotp_can_send_t)(void *ctx, uint32_t can_id, const uint8_t data[ISOTP_CAN_DL]);

typedef enum {
    ISOTP_OK = 0,
    ISOTP_ERR_PARAM,
    ISOTP_ERR_BUSY,
    ISOTP_ERR_SEND
} isotp_status_t;

/** Outcome of the last transmission / reception (ISO 15765-2 N_Result). */
typedef enum {
    ISOTP_RESULT_NONE = 0,
    ISOTP_RESULT_TIMEOUT_BS,   /**< Sender: no flow control within the timeout. */
    ISOTP_RESULT_TIMEOUT_CR,   /**< Receiver: no consecutive frame within the timeout. */
    ISOTP_RESULT_WRONG_SN,     /**< Receiver: consecutive frame out of sequence. */
    ISOTP_RESULT_INVALID_FS,   /**< Sender: unknown flow status. */
    ISOTP_RESULT_OVERFLOW,     /**< Message larger than the receiver buffer. */
    ISOTP_RESULT_WFT_OVRN,     /**< Sender: too many wait frames. */
    ISOTP_RESULT_UNEXP_PDU,    /**< Receiver: new message interrupted a reception. */
    ISOTP_RESULT_SEND_FAILED   /**< CAN driver refused a frame. */
} isotp_result_t;

typedef struct {
    uint32_t tx_id;            /**< CAN id of the frames we send. */
    uint32_t rx_id;            /**< CAN id of the frames we accept. */
    uint8_t block_size;        /**< BS we ask the sender for (0 = no further flow control). */
    uint8_t st_min;            /**< STmin we ask the sender for (0x00-0x7F ms, 0xF1-0xF9 us). */
    uint8_t padding;           /**< Value of unused frame bytes. */
    uint8_t max_wait_frames;   /**< Wait frames accepted before giving up. */
    uint32_t timeout_ms;       /**< N_Bs and N_Cr. */
    isotp_can_send_t send;
    void *send_ctx;
    uint8_t *rx_buf;
    uint16_t rx_buf_size;
    uint8_t *tx_buf;
    uint16_t tx_buf_size;
} isotp_config_t;

/** Link state; treat as opaque (fields are visible for tests and diagnostics). */
typedef struct {
    isotp_config_t cfg;
    uint8_t tx_state;
    uint16_t tx_len;
    uint16_t tx_pos;
    uint8_t tx_sn;
    uint8_t tx_bs;
    uint8_t tx_block_count;
    uint8_t tx_wait_count;
    uint32_t tx_st_ms;
    uint32_t tx_timer;
    uint32_t tx_next;
    uint8_t rx_state;
    bool rx_ready;
    uint16_t rx_len;
    uint16_t rx_pos;
    uint8_t rx_sn;
    uint8_t rx_block_count;
    uint32_t rx_timer;
    isotp_result_t last_tx_result;
    isotp_result_t last_rx_result;
    uint32_t tx_errors;
    uint32_t rx_errors;
} isotp_link_t;

isotp_status_t isotp_init(isotp_link_t *link, const isotp_config_t *cfg);

/** Start sending a message (copied into tx_buf); the rest is sent from isotp_poll(). */
isotp_status_t isotp_send(isotp_link_t *link, const uint8_t *data, uint16_t len, uint32_t now_ms);

/** Feed a received CAN frame; frames with another id are ignored. */
void isotp_on_can_frame(isotp_link_t *link, uint32_t can_id, const uint8_t *data, uint8_t dlc, uint32_t now_ms);

/** Send due consecutive frames and check timeouts; call at least every millisecond. */
void isotp_poll(isotp_link_t *link, uint32_t now_ms);

bool isotp_tx_busy(const isotp_link_t *link);

/** Complete received message or NULL; stays valid until isotp_rx_release(). */
const uint8_t *isotp_rx_get(const isotp_link_t *link, uint16_t *len);

void isotp_rx_release(isotp_link_t *link);

#ifdef __cplusplus
}
#endif

#endif /* UDS_ISOTP_H */
