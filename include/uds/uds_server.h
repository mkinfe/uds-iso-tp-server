/**
 * @file    uds_server.h
 * @brief   UDS (ISO 14229-1) diagnostic server: sessions, security access, data identifiers,
 *          routines and a flash download sequence.
 *
 * Transport independent: uds_server_process() takes one complete request and writes the
 * response. uds_node.h connects it to ISO-TP. No dynamic memory; all state is in uds_server_t.
 */
#ifndef UDS_SERVER_H
#define UDS_SERVER_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Service identifiers */
#define UDS_SID_SESSION_CONTROL        0x10u
#define UDS_SID_ECU_RESET              0x11u
#define UDS_SID_READ_DATA_BY_ID        0x22u
#define UDS_SID_SECURITY_ACCESS        0x27u
#define UDS_SID_WRITE_DATA_BY_ID       0x2Eu
#define UDS_SID_ROUTINE_CONTROL        0x31u
#define UDS_SID_REQUEST_DOWNLOAD       0x34u
#define UDS_SID_TRANSFER_DATA          0x36u
#define UDS_SID_REQUEST_TRANSFER_EXIT  0x37u
#define UDS_SID_TESTER_PRESENT         0x3Eu
#define UDS_NEGATIVE_RESPONSE          0x7Fu
#define UDS_POSITIVE_OFFSET            0x40u
#define UDS_SUPPRESS_POS_RESPONSE      0x80u

/* Negative response codes */
#define UDS_NRC_SERVICE_NOT_SUPPORTED              0x11u
#define UDS_NRC_SUBFUNCTION_NOT_SUPPORTED          0x12u
#define UDS_NRC_INCORRECT_LENGTH                   0x13u
#define UDS_NRC_RESPONSE_TOO_LONG                  0x14u
#define UDS_NRC_CONDITIONS_NOT_CORRECT             0x22u
#define UDS_NRC_REQUEST_SEQUENCE_ERROR             0x24u
#define UDS_NRC_REQUEST_OUT_OF_RANGE               0x31u
#define UDS_NRC_SECURITY_ACCESS_DENIED             0x33u
#define UDS_NRC_INVALID_KEY                        0x35u
#define UDS_NRC_EXCEEDED_ATTEMPTS                  0x36u
#define UDS_NRC_TIME_DELAY_NOT_EXPIRED             0x37u
#define UDS_NRC_UPLOAD_DOWNLOAD_NOT_ACCEPTED       0x70u
#define UDS_NRC_TRANSFER_DATA_SUSPENDED            0x71u
#define UDS_NRC_GENERAL_PROGRAMMING_FAILURE        0x72u
#define UDS_NRC_WRONG_BLOCK_SEQUENCE_COUNTER       0x73u
#define UDS_NRC_SUBFUNCTION_NOT_SUPPORTED_IN_SESSION 0x7Eu
#define UDS_NRC_SERVICE_NOT_SUPPORTED_IN_SESSION   0x7Fu

/* Sessions */
#define UDS_SESSION_DEFAULT      0x01u
#define UDS_SESSION_PROGRAMMING  0x02u
#define UDS_SESSION_EXTENDED     0x03u

/* Routines */
#define UDS_RID_ERASE_MEMORY     0xFF00u
#define UDS_RID_CHECK_MEMORY     0x0202u

#define UDS_SECURITY_LEVEL       0x01u
#define UDS_SEED_SIZE            16u
#define UDS_KEY_SIZE             16u
#define UDS_MAX_BLOCK_DATA       256u   /* data bytes per TransferData request */
#define UDS_MAX_DIDS_PER_READ    8u
#define UDS_MIN_RESPONSE_SIZE    (2u + UDS_SEED_SIZE) /* longest fixed-size response */
#define UDS_P2_MS                50u
#define UDS_P2_STAR_10MS         500u   /* 5000 ms */

/* Data identifier access flags */
#define UDS_DID_READ             0x01u
#define UDS_DID_WRITE            0x02u
#define UDS_DID_SECURED_WRITE    0x04u  /* write needs an unlocked security level */

typedef struct {
    uint16_t id;
    uint16_t len;
    uint8_t access;
    uint8_t *data;
} uds_did_t;

/** Platform services. Flash may be programmed only once per erase (write gets erased bytes). */
typedef struct {
    bool (*erase)(void *ctx, uint32_t addr, uint32_t len);
    bool (*write)(void *ctx, uint32_t addr, const uint8_t *data, uint32_t len);
    bool (*read)(void *ctx, uint32_t addr, uint8_t *data, uint32_t len);
    bool (*random)(void *ctx, uint8_t *buf, uint32_t len); /**< Cryptographic RNG for seeds. */
    void *ctx;
} uds_platform_t;

typedef struct {
    uds_platform_t platform;
    const uds_did_t *dids;
    uint16_t did_count;
    uint32_t mem_start;          /**< Programmable memory window. */
    uint32_t mem_size;
    const uint8_t *secret;       /**< Security access secret shared with the tester. */
    uint16_t secret_len;
    uint8_t max_attempts;        /**< Wrong keys before the lockout delay. */
    uint32_t security_delay_ms;  /**< Lockout delay; also applied after start-up. */
    uint32_t s3_timeout_ms;      /**< Non-default session falls back after this idle time. */
} uds_config_t;

/** Server state; treat as opaque (fields are visible for tests and diagnostics). */
typedef struct {
    uds_config_t cfg;
    bool initialised;
    uint8_t session;
    uint32_t last_request_ms;
    bool unlocked;
    bool seed_valid;
    uint8_t seed[UDS_SEED_SIZE];
    uint8_t failed_attempts;
    bool delay_active;
    uint32_t delay_start_ms;
    bool erased_valid;
    uint32_t erased_addr;
    uint32_t erased_len;
    bool download_active;
    uint32_t dl_addr;
    uint32_t dl_size;
    uint32_t dl_done;
    uint8_t dl_next_bsc;
    uint8_t dl_last_bsc;
    bool dl_any_block;
    bool check_valid;
    uint32_t check_addr;
    uint32_t check_len;
    uint8_t reset_pending;
} uds_server_t;

bool uds_server_init(uds_server_t *s, const uds_config_t *cfg, uint32_t now_ms);

/**
 * Process one request. resp_size must be at least UDS_MIN_RESPONSE_SIZE; ReadDataByIdentifier
 * answers NRC 0x14 when its data does not fit. Returns the response length (0 = no response:
 * suppressed positive response, a negative response not sent to functional requests, or
 * invalid arguments).
 */
uint16_t uds_server_process(uds_server_t *s, const uint8_t *req, uint16_t req_len, bool functional,
                            uint32_t now_ms, uint8_t *resp, uint16_t resp_size);

/** Session timeout (S3); call regularly. */
void uds_server_poll(uds_server_t *s, uint32_t now_ms);

/** Reset type requested by ECUReset (0 = none); the application resets after the response. */
uint8_t uds_server_take_reset(uds_server_t *s);

#ifdef __cplusplus
}
#endif

#endif /* UDS_SERVER_H */
