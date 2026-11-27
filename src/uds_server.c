/**
 * @file    uds_server.c
 * @brief   UDS (ISO 14229-1) diagnostic server.
 *
 * The dispatcher checks service, session and minimum length, writes the positive response SID
 * and calls the handler. A handler returns 0 (response bytes from index 1 in m->resp, total
 * length in m->resp_len) or a negative response code. Handlers check in ISO 14229-1 order:
 * length, sub-function, conditions, sequence, range, security.
 */
#include "uds/uds_server.h"

#include <string.h>

#include "uds/crc32.h"
#include "uds/uds_key.h"

#define SESSION_BIT(s) ((uint8_t)(1u << (s)))
#define S_ALL          (uint8_t)(SESSION_BIT(UDS_SESSION_DEFAULT) | SESSION_BIT(UDS_SESSION_PROGRAMMING) | \
                                 SESSION_BIT(UDS_SESSION_EXTENDED))
#define S_EXT_PRG      (uint8_t)(SESSION_BIT(UDS_SESSION_PROGRAMMING) | SESSION_BIT(UDS_SESSION_EXTENDED))
#define S_PRG          SESSION_BIT(UDS_SESSION_PROGRAMMING)
#define CHECK_CHUNK    64u

typedef struct {
    const uint8_t *req;
    uint16_t len;
    uint32_t now;
    uint8_t *resp;
    uint16_t resp_size;
    uint16_t resp_len;
} msg_t;

typedef uint8_t (*handler_t)(uds_server_t *s, msg_t *m);

typedef struct {
    uint8_t sid;
    uint8_t sessions;
    bool has_subfunction;
    handler_t handler;
} service_t;

static bool elapsed(uint32_t now, uint32_t since, uint32_t ms)
{
    return (uint32_t)(now - since) >= ms;
}

static uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint32_t)p[0] << 8u) | (uint32_t)p[1]);
}

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)get_u16(p) << 16u) | (uint32_t)get_u16(&p[2]);
}

static void put_u16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 8u) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static uint8_t subfunction(const msg_t *m)
{
    return (uint8_t)(m->req[1] & 0x7Fu);
}

/* [addr, addr+size) inside [start, start+len), overflow-safe */
static bool range_inside(uint32_t addr, uint32_t size, uint32_t start, uint32_t len)
{
    return (size != 0u) && (addr >= start) && ((addr - start) <= len) && (size <= (len - (addr - start)));
}

static void enter_session(uds_server_t *s, uint8_t session)
{
    s->unlocked = false;
    s->seed_valid = false;
    s->download_active = false;
    s->session = session;
}

static const uds_did_t *find_did(const uds_server_t *s, uint16_t id)
{
    for (uint16_t i = 0u; i < s->cfg.did_count; i++) {
        if (s->cfg.dids[i].id == id) {
            return &s->cfg.dids[i];
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ 0x10 DiagnosticSessionControl */
static uint8_t svc_session(uds_server_t *s, msg_t *m)
{
    const uint8_t sub = subfunction(m);

    if (m->len != 2u) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if ((sub < UDS_SESSION_DEFAULT) || (sub > UDS_SESSION_EXTENDED)) {
        return UDS_NRC_SUBFUNCTION_NOT_SUPPORTED;
    }
    if ((sub == UDS_SESSION_PROGRAMMING) && (s->session == UDS_SESSION_DEFAULT)) {
        return UDS_NRC_CONDITIONS_NOT_CORRECT; /* programming only via the extended session */
    }
    enter_session(s, sub);
    m->resp[1] = sub;
    put_u16(&m->resp[2], UDS_P2_MS);
    put_u16(&m->resp[4], UDS_P2_STAR_10MS);
    m->resp_len = 6u;
    return 0u;
}

/* ------------------------------------------------------------------ 0x11 ECUReset */
static uint8_t svc_reset(uds_server_t *s, msg_t *m)
{
    const uint8_t sub = subfunction(m);

    if (m->len != 2u) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if ((sub != 0x01u) && (sub != 0x03u)) {
        return UDS_NRC_SUBFUNCTION_NOT_SUPPORTED; /* hard reset and soft reset only */
    }
    s->reset_pending = sub;
    m->resp[1] = sub;
    m->resp_len = 2u;
    return 0u;
}

/* ------------------------------------------------------------------ 0x3E TesterPresent */
static uint8_t svc_tester_present(uds_server_t *s, msg_t *m)
{
    (void)s;
    if (m->len != 2u) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if (subfunction(m) != 0u) {
        return UDS_NRC_SUBFUNCTION_NOT_SUPPORTED;
    }
    m->resp[1] = 0u;
    m->resp_len = 2u;
    return 0u;
}

/* ------------------------------------------------------------------ 0x22 ReadDataByIdentifier */
static uint8_t svc_read_did(uds_server_t *s, msg_t *m)
{
    const uint32_t ids = ((uint32_t)m->len - 1u) / 2u;
    uint32_t pos = 1u;

    if ((m->len < 3u) || ((((uint32_t)m->len - 1u) % 2u) != 0u) || (ids > UDS_MAX_DIDS_PER_READ)) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    for (uint32_t i = 1u; i < m->len; i += 2u) {
        const uds_did_t *d = find_did(s, get_u16(&m->req[i]));
        if ((d == NULL) || ((d->access & UDS_DID_READ) == 0u)) {
            continue; /* unsupported identifiers are skipped */
        }
        if ((pos + 2u + d->len) > m->resp_size) {
            return UDS_NRC_RESPONSE_TOO_LONG;
        }
        m->resp[pos] = m->req[i];
        m->resp[pos + 1u] = m->req[i + 1u];
        (void)memcpy(&m->resp[pos + 2u], d->data, d->len);
        pos += 2u + (uint32_t)d->len;
    }
    if (pos == 1u) {
        return UDS_NRC_REQUEST_OUT_OF_RANGE;
    }
    m->resp_len = (uint16_t)pos;
    return 0u;
}

/* ------------------------------------------------------------------ 0x2E WriteDataByIdentifier */
static uint8_t svc_write_did(uds_server_t *s, msg_t *m)
{
    const uds_did_t *d;

    if (m->len < 4u) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    d = find_did(s, get_u16(&m->req[1]));
    if ((d == NULL) || ((d->access & UDS_DID_WRITE) == 0u)) {
        return UDS_NRC_REQUEST_OUT_OF_RANGE;
    }
    if (((uint32_t)m->len - 3u) != d->len) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if (((d->access & UDS_DID_SECURED_WRITE) != 0u) && !s->unlocked) {
        return UDS_NRC_SECURITY_ACCESS_DENIED;
    }
    (void)memcpy(d->data, &m->req[3], d->len);
    m->resp[1] = m->req[1];
    m->resp[2] = m->req[2];
    m->resp_len = 3u;
    return 0u;
}

/* ------------------------------------------------------------------ 0x27 SecurityAccess */
static uint8_t security_request_seed(uds_server_t *s, msg_t *m)
{
    if (m->len != 2u) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if (s->delay_active) {
        if (!elapsed(m->now, s->delay_start_ms, s->cfg.security_delay_ms)) {
            return UDS_NRC_TIME_DELAY_NOT_EXPIRED;
        }
        s->delay_active = false;
        s->failed_attempts = 0u;
    }
    if (s->unlocked) {
        (void)memset(&m->resp[2], 0, UDS_SEED_SIZE); /* already unlocked: zero seed */
    }
    else {
        if (!s->cfg.platform.random(s->cfg.platform.ctx, s->seed, UDS_SEED_SIZE)) {
            return UDS_NRC_CONDITIONS_NOT_CORRECT;
        }
        s->seed_valid = true;
        (void)memcpy(&m->resp[2], s->seed, UDS_SEED_SIZE);
    }
    m->resp[1] = UDS_SECURITY_LEVEL;
    m->resp_len = (uint16_t)(2u + UDS_SEED_SIZE);
    return 0u;
}

static uint8_t security_send_key(uds_server_t *s, msg_t *m)
{
    uint8_t expected[UDS_KEY_SIZE];
    uint32_t diff = 0u;

    if (m->len != (2u + UDS_KEY_SIZE)) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if (!s->seed_valid) {
        return UDS_NRC_REQUEST_SEQUENCE_ERROR;
    }
    s->seed_valid = false; /* every seed allows exactly one attempt */
    uds_key_compute(s->cfg.secret, s->cfg.secret_len, s->seed, UDS_SECURITY_LEVEL, expected);
    for (uint32_t i = 0u; i < UDS_KEY_SIZE; i++) {
        diff |= (uint32_t)expected[i] ^ (uint32_t)m->req[2u + i]; /* constant time */
    }
    (void)memset(expected, 0, sizeof expected);
    if (diff != 0u) {
        s->failed_attempts++;
        if (s->failed_attempts >= s->cfg.max_attempts) {
            s->delay_active = true;
            s->delay_start_ms = m->now;
            return UDS_NRC_EXCEEDED_ATTEMPTS;
        }
        return UDS_NRC_INVALID_KEY;
    }
    s->unlocked = true;
    s->failed_attempts = 0u;
    m->resp[1] = (uint8_t)(UDS_SECURITY_LEVEL + 1u);
    m->resp_len = 2u;
    return 0u;
}

static uint8_t svc_security(uds_server_t *s, msg_t *m)
{
    const uint8_t sub = subfunction(m);

    if (sub == UDS_SECURITY_LEVEL) {
        return security_request_seed(s, m);
    }
    if (sub == (uint8_t)(UDS_SECURITY_LEVEL + 1u)) {
        return security_send_key(s, m);
    }
    return UDS_NRC_SUBFUNCTION_NOT_SUPPORTED;
}

/* ------------------------------------------------------------------ 0x31 RoutineControl */
static uint8_t routine_erase(uds_server_t *s, const msg_t *m)
{
    uint32_t addr;
    uint32_t size;

    if (m->len != 12u) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    addr = get_u32(&m->req[4]);
    size = get_u32(&m->req[8]);
    if (!range_inside(addr, size, s->cfg.mem_start, s->cfg.mem_size)) {
        return UDS_NRC_REQUEST_OUT_OF_RANGE;
    }
    if (!s->unlocked) {
        return UDS_NRC_SECURITY_ACCESS_DENIED;
    }
    if (s->download_active) {
        return UDS_NRC_CONDITIONS_NOT_CORRECT;
    }
    s->check_valid = false;
    s->erased_valid = false;
    if (!s->cfg.platform.erase(s->cfg.platform.ctx, addr, size)) {
        return UDS_NRC_GENERAL_PROGRAMMING_FAILURE;
    }
    s->erased_valid = true;
    s->erased_addr = addr;
    s->erased_len = size;
    return 0u;
}

static uint8_t routine_check(uds_server_t *s, const msg_t *m, uint8_t *status)
{
    uint8_t buf[CHECK_CHUNK];
    uint32_t crc = 0u;

    if (m->len != 8u) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if (!s->unlocked) {
        return UDS_NRC_SECURITY_ACCESS_DENIED;
    }
    if (!s->check_valid) {
        return UDS_NRC_REQUEST_SEQUENCE_ERROR;
    }
    for (uint32_t done = 0u; done < s->check_len; done += CHECK_CHUNK) {
        const uint32_t n = ((s->check_len - done) < CHECK_CHUNK) ? (s->check_len - done) : CHECK_CHUNK;
        if (!s->cfg.platform.read(s->cfg.platform.ctx, s->check_addr + done, buf, n)) {
            return UDS_NRC_GENERAL_PROGRAMMING_FAILURE;
        }
        crc = uds_crc32(crc, buf, n);
    }
    *status = (uint8_t)((crc == get_u32(&m->req[4])) ? 0x00u : 0x01u);
    return 0u;
}

static uint8_t svc_routine(uds_server_t *s, msg_t *m)
{
    uint8_t status = 0u;
    uint8_t nrc;
    uint16_t rid;

    if (m->len < 4u) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if (subfunction(m) != 0x01u) {
        return UDS_NRC_SUBFUNCTION_NOT_SUPPORTED; /* startRoutine only */
    }
    rid = get_u16(&m->req[2]);
    if (rid == UDS_RID_ERASE_MEMORY) {
        nrc = routine_erase(s, m);
    }
    else if (rid == UDS_RID_CHECK_MEMORY) {
        nrc = routine_check(s, m, &status);
    }
    else {
        nrc = UDS_NRC_REQUEST_OUT_OF_RANGE;
    }
    if (nrc == 0u) {
        m->resp[1] = 0x01u;
        m->resp[2] = m->req[2];
        m->resp[3] = m->req[3];
        m->resp[4] = status;
        m->resp_len = 5u;
    }
    return nrc;
}

/* ------------------------------------------------------------------ 0x34 RequestDownload */
static uint8_t svc_request_download(uds_server_t *s, msg_t *m)
{
    uint32_t addr;
    uint32_t size;

    if (m->len < 3u) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if ((m->req[1] != 0x00u) || (m->req[2] != 0x44u)) {
        return UDS_NRC_REQUEST_OUT_OF_RANGE; /* no compression/encryption; 4-byte address and size */
    }
    if (m->len != 11u) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    addr = get_u32(&m->req[3]);
    size = get_u32(&m->req[7]);
    if (!range_inside(addr, size, s->cfg.mem_start, s->cfg.mem_size)) {
        return UDS_NRC_REQUEST_OUT_OF_RANGE;
    }
    if (!s->unlocked) {
        return UDS_NRC_SECURITY_ACCESS_DENIED;
    }
    if (s->download_active) {
        return UDS_NRC_CONDITIONS_NOT_CORRECT;
    }
    if (!s->erased_valid || !range_inside(addr, size, s->erased_addr, s->erased_len)) {
        return UDS_NRC_UPLOAD_DOWNLOAD_NOT_ACCEPTED; /* each download needs a fresh erase */
    }
    s->erased_valid = false;
    s->check_valid = false;
    s->download_active = true;
    s->dl_addr = addr;
    s->dl_size = size;
    s->dl_done = 0u;
    s->dl_next_bsc = 1u;
    s->dl_any_block = false;
    m->resp[1] = 0x20u; /* maxNumberOfBlockLength is 2 bytes long */
    put_u16(&m->resp[2], UDS_MAX_BLOCK_DATA + 2u);
    m->resp_len = 4u;
    return 0u;
}

/* ------------------------------------------------------------------ 0x36 TransferData */
static uint8_t svc_transfer_data(uds_server_t *s, msg_t *m)
{
    uint8_t bsc;
    uint32_t n;

    if (m->len < 2u) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if (!s->download_active) {
        return UDS_NRC_REQUEST_SEQUENCE_ERROR;
    }
    bsc = m->req[1];
    n = (uint32_t)m->len - 2u;
    if (bsc == s->dl_next_bsc) {
        if ((n == 0u) || (n > UDS_MAX_BLOCK_DATA)) {
            return UDS_NRC_INCORRECT_LENGTH;
        }
        if (n > (s->dl_size - s->dl_done)) {
            return UDS_NRC_TRANSFER_DATA_SUSPENDED;
        }
        if (!s->cfg.platform.write(s->cfg.platform.ctx, s->dl_addr + s->dl_done, &m->req[2], n)) {
            s->download_active = false; /* bytes may be half written: erase again */
            return UDS_NRC_GENERAL_PROGRAMMING_FAILURE;
        }
        s->dl_done += n;
        s->dl_last_bsc = bsc;
        s->dl_next_bsc = (uint8_t)(bsc + 1u);
        s->dl_any_block = true;
    }
    else if (!s->dl_any_block || (bsc != s->dl_last_bsc)) {
        return UDS_NRC_WRONG_BLOCK_SEQUENCE_COUNTER;
    }
    else {
        /* repeated last block (response lost): acknowledge without writing again */
    }
    m->resp[1] = bsc;
    m->resp_len = 2u;
    return 0u;
}

/* ------------------------------------------------------------------ 0x37 RequestTransferExit */
static uint8_t svc_transfer_exit(uds_server_t *s, msg_t *m)
{
    if (m->len != 1u) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if (!s->download_active || (s->dl_done != s->dl_size)) {
        return UDS_NRC_REQUEST_SEQUENCE_ERROR;
    }
    s->download_active = false;
    s->check_valid = true;
    s->check_addr = s->dl_addr;
    s->check_len = s->dl_size;
    m->resp_len = 1u;
    return 0u;
}

static const service_t services[] = {
    { UDS_SID_SESSION_CONTROL, S_ALL, true, svc_session },
    { UDS_SID_ECU_RESET, S_ALL, true, svc_reset },
    { UDS_SID_READ_DATA_BY_ID, S_ALL, false, svc_read_did },
    { UDS_SID_SECURITY_ACCESS, S_EXT_PRG, true, svc_security },
    { UDS_SID_WRITE_DATA_BY_ID, S_EXT_PRG, false, svc_write_did },
    { UDS_SID_ROUTINE_CONTROL, S_PRG, true, svc_routine },
    { UDS_SID_REQUEST_DOWNLOAD, S_PRG, false, svc_request_download },
    { UDS_SID_TRANSFER_DATA, S_PRG, false, svc_transfer_data },
    { UDS_SID_REQUEST_TRANSFER_EXIT, S_PRG, false, svc_transfer_exit },
    { UDS_SID_TESTER_PRESENT, S_ALL, true, svc_tester_present },
};

static const service_t *find_service(uint8_t sid)
{
    for (uint32_t i = 0u; i < (sizeof services / sizeof services[0]); i++) {
        if (services[i].sid == sid) {
            return &services[i];
        }
    }
    return NULL;
}

/* NRCs that are not sent in response to functionally addressed requests (ISO 14229-1 7.5) */
static bool silent_when_functional(uint8_t nrc)
{
    return (nrc == UDS_NRC_SERVICE_NOT_SUPPORTED) || (nrc == UDS_NRC_SUBFUNCTION_NOT_SUPPORTED) ||
           (nrc == UDS_NRC_REQUEST_OUT_OF_RANGE) || (nrc == UDS_NRC_SERVICE_NOT_SUPPORTED_IN_SESSION) ||
           (nrc == UDS_NRC_SUBFUNCTION_NOT_SUPPORTED_IN_SESSION);
}

bool uds_server_init(uds_server_t *s, const uds_config_t *cfg, uint32_t now_ms)
{
    if (s == NULL) {
        return false;
    }
    (void)memset(s, 0, sizeof *s);
    if ((cfg == NULL) || (cfg->platform.erase == NULL) || (cfg->platform.write == NULL) ||
        (cfg->platform.read == NULL) || (cfg->platform.random == NULL) || (cfg->secret == NULL) ||
        (cfg->secret_len == 0u) || ((cfg->dids == NULL) && (cfg->did_count != 0u)) || (cfg->mem_size == 0u) ||
        ((cfg->mem_size - 1u) > (0xFFFFFFFFu - cfg->mem_start)) || (cfg->max_attempts == 0u) ||
        (cfg->s3_timeout_ms == 0u)) {
        return false;
    }
    s->cfg = *cfg;
    s->session = UDS_SESSION_DEFAULT;
    s->last_request_ms = now_ms;
    s->delay_active = (cfg->security_delay_ms != 0u); /* start-up delay against reset-and-retry attacks */
    s->delay_start_ms = now_ms;
    s->initialised = true;
    return true;
}

void uds_server_poll(uds_server_t *s, uint32_t now_ms)
{
    if ((s == NULL) || !s->initialised) {
        return;
    }
    if ((s->session != UDS_SESSION_DEFAULT) && elapsed(now_ms, s->last_request_ms, s->cfg.s3_timeout_ms)) {
        enter_session(s, UDS_SESSION_DEFAULT);
    }
}

uint16_t uds_server_process(uds_server_t *s, const uint8_t *req, uint16_t req_len, bool functional,
                            uint32_t now_ms, uint8_t *resp, uint16_t resp_size)
{
    const service_t *svc;
    msg_t m = { req, req_len, now_ms, resp, resp_size, 0u };
    bool suppress = false;
    uint8_t nrc;

    if ((s == NULL) || !s->initialised || (req == NULL) || (resp == NULL) || (req_len == 0u) ||
        (resp_size < UDS_MIN_RESPONSE_SIZE)) {
        return 0u;
    }
    uds_server_poll(s, now_ms);
    s->last_request_ms = now_ms;
    svc = find_service(req[0]);
    if (svc == NULL) {
        nrc = UDS_NRC_SERVICE_NOT_SUPPORTED;
    }
    else if ((svc->sessions & SESSION_BIT(s->session)) == 0u) {
        nrc = UDS_NRC_SERVICE_NOT_SUPPORTED_IN_SESSION;
    }
    else if (svc->has_subfunction && (req_len < 2u)) {
        nrc = UDS_NRC_INCORRECT_LENGTH;
    }
    else {
        suppress = svc->has_subfunction && ((req[1] & UDS_SUPPRESS_POS_RESPONSE) != 0u);
        resp[0] = (uint8_t)(req[0] + UDS_POSITIVE_OFFSET);
        nrc = svc->handler(s, &m);
    }
    if (nrc != 0u) {
        if (functional && silent_when_functional(nrc)) {
            return 0u;
        }
        resp[0] = UDS_NEGATIVE_RESPONSE;
        resp[1] = req[0];
        resp[2] = nrc;
        return 3u;
    }
    return suppress ? 0u : m.resp_len;
}

uint8_t uds_server_take_reset(uds_server_t *s)
{
    uint8_t r = 0u;

    if (s != NULL) {
        r = s->reset_pending;
        s->reset_pending = 0u;
    }
    return r;
}
