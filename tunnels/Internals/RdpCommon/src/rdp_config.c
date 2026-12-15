#include "RdpCommon/rdp_config.h"

#include "RdpCommon/rdp_frame.h"
#include "RdpCommon/rdp_private.h"
#include "RdpCommon/rdp_prelude.h"

#include "loggers/network_logger.h"



/* AES-256 first (ECDHE-RSA-AES256-GCM-SHA384 preferred). */
static const char kRdpCiphersTls12[] =
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305";

/* secp384r1 is preferred for the TLS 1.2 ECDHE exchange. Applied only to the TLS 1.2 profile:
 * in TLS 1.3 a group preference could force HelloRetryRequest, which not every server handles. */
static const char kRdpGroupsTls12[] = "P-384:P-256:X25519";

/* Client reference: a FreeRDP-style ClientHello. Only members the TLS provider (BoringSSL) can really do are listed; the
 * rest of the reference (DHE suites, ed448/ffdhe/x448, encrypt_then_mac, SCSV-instead-of-renegotiation_info) is
 * not reproduced. */
static const uint16_t kClientFreerdpTls13[] = {0x1302, 0x1303, 0x1301};
static const uint16_t kClientFreerdpTls12[] = {0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc023, 0xc027,
                                               0xc00a, 0xc014, 0xc009, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f};
static const uint16_t kClientFreerdpSigalgs[] = {0x0403, 0x0503, 0x0603, 0x0807, 0x0804,
                                                 0x0805, 0x0806, 0x0401, 0x0501, 0x0601};
static const uint16_t kClientFreerdpExtensions[] = {0, 11, 10, 35, 22, 23, 13, 43, 45, 51};
static const uint8_t  kClientFreerdpPointFormats[] = {0, 1, 2};

/* These profiles are unvalidated: they are
 * development profiles and every use says so. */
static const rdp_wire_profile_t kRdpProfiles[] = {
    {.name              = "local-rdp-tls12-v1",
     .offered_protocols = kRdpDefaultOffer,
     .tls_min_version   = 0x0303,
     .tls_max_version   = 0x0303,
     .tls12_ciphers     = kRdpCiphersTls12,
     .tls_groups        = kRdpGroupsTls12,
     .validated         = false},
    {.name              = "dev-unvalidated-v1",
     .offered_protocols = kRdpDefaultOffer,
     .tls_min_version   = 0x0303,
     .tls_max_version   = 0x0304,
     .tls12_ciphers     = kRdpCiphersTls12,
     .validated         = false},
    {.name              = "client-freerdp-ref-v1",
     .offered_protocols = kRdpDefaultOffer,
     .tls_min_version   = 0x0303,
     .tls_max_version   = 0x0304,
     .tls12_ciphers     = kRdpCiphersTls12,
     .validated         = false,
     .client            = {.groups                = "X25519:P-256:P-521:P-384",
                           .sigalgs               = kClientFreerdpSigalgs,
                           .sigalg_count          = ARRAY_SIZE(kClientFreerdpSigalgs),
                           .tls13_ciphers         = kClientFreerdpTls13,
                           .tls13_cipher_count    = ARRAY_SIZE(kClientFreerdpTls13),
                           .tls12_ciphers         = kClientFreerdpTls12,
                           .tls12_cipher_count    = ARRAY_SIZE(kClientFreerdpTls12),
                           .extension_order       = kClientFreerdpExtensions,
                           .extension_count       = ARRAY_SIZE(kClientFreerdpExtensions),
                           .ec_point_formats      = kClientFreerdpPointFormats,
                           .ec_point_format_count = ARRAY_SIZE(kClientFreerdpPointFormats),
                           .session_ticket        = true}},
};

const rdp_wire_profile_t *rdpWireProfileFind(const char *name)
{
    for (size_t i = 0; i < ARRAY_SIZE(kRdpProfiles); ++i)
    {
        if (strcmp(kRdpProfiles[i].name, name) == 0)
        {
            return &kRdpProfiles[i];
        }
    }
    return NULL;
}

bool rdpConfigCheckKeys(const cJSON *object, const char *const *allowed, size_t allowed_count, const char *node,
                        const char *scope)
{
    if (! cJSON_IsObject(object))
    {
        LOGF("%s: %s must be an object", node, scope);
        return false;
    }
    for (const cJSON *item = object->child; item != NULL; item = item->next)
    {
        bool known = false;
        for (size_t i = 0; i < allowed_count; ++i)
        {
            if (item->string != NULL && strcmp(item->string, allowed[i]) == 0)
            {
                known = true;
                break;
            }
        }
        if (! known)
        {
            LOGF("%s: unknown setting in %s", node, scope);
            return false;
        }
        for (const cJSON *other = item->next; other != NULL; other = other->next)
        {
            if (other->string != NULL && strcmp(other->string, item->string) == 0)
            {
                LOGF("%s: duplicate setting \"%s\" in %s", node, item->string, scope);
                return false;
            }
        }
    }
    return true;
}

const cJSON *rdpConfigRequireObject(const cJSON *parent, const char *key, const char *node)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(parent, key);
    if (item == NULL || ! cJSON_IsObject(item) || item->child == NULL)
    {
        LOGF("%s: %s must be a non-empty object", node, key);
        return NULL;
    }
    return item;
}

bool rdpConfigRequireString(const cJSON *parent, const char *key, const char *node, const char **out)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(parent, key);
    if (item == NULL || ! cJSON_IsString(item) || item->valuestring == NULL || item->valuestring[0] == '\0' ||
        (item->type & cJSON_StringHasEmbeddedNul) != 0 ||
        ! configLexicalCheckEncodingQuiet(item->valuestring, stringLength(item->valuestring)))
    {
        LOGF("%s: %s must be a non-empty string without embedded NUL", node, key);
        return false;
    }
    *out = item->valuestring;
    return true;
}

bool rdpConfigOptionalU32(const cJSON *parent, const char *key, const char *node, uint32_t minimum, uint32_t maximum,
                          uint32_t default_value, uint32_t *out)
{
    *out                = default_value;
    const cJSON *item   = cJSON_GetObjectItemCaseSensitive(parent, key);
    if (item == NULL)
    {
        return true;
    }
    int64_t value;
    if (! jsonGetIntegerInRange(item, (int64_t) minimum, (int64_t) maximum, &value))
    {
        LOGF("%s: %s must be an integer between %u and %u", node, key, (unsigned) minimum, (unsigned) maximum);
        return false;
    }
    *out = (uint32_t) value;
    return true;
}

bool rdpConfigParseHex32(const char *hex, uint8_t out[32])
{
    if (stringLength(hex) != 64)
    {
        return false;
    }
    for (size_t i = 0; i < 32; ++i)
    {
        int v[2];
        for (size_t j = 0; j < 2; ++j)
        {
            const char c = hex[i * 2 + j];
            if (c >= '0' && c <= '9')
                v[j] = c - '0';
            else if (c >= 'a' && c <= 'f')
                v[j] = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F')
                v[j] = c - 'A' + 10;
            else
                return false;
        }
        out[i] = (uint8_t) ((v[0] << 4) | v[1]);
    }
    return true;
}

bool rdpConfigLoadKeyFile(const char *path, uint8_t out[32])
{
    size_t length = 0;
    char  *text   = readFileWithLength(path, &length);
    if (text == NULL)
    {
        return false;
    }
    while (length > 0 && (text[length - 1] == '\n' || text[length - 1] == '\r' || text[length - 1] == ' ' ||
                          text[length - 1] == '\t'))
    {
        text[--length] = '\0';
    }
    const bool ok = length == 64 && rdpConfigParseHex32(text, out);
    wCryptoZero(text, length);
    memoryFree(text);
    return ok;
}

void rdpLimitsSetDefaults(rdp_limits_t *l)
{
    *l = (rdp_limits_t) {.max_opening_bytes          = 65535,
                         .precommit_bytes            = 256U * 1024U,
                         .precommit_charge           = 1024U * 1024U,
                         .precommit_entries          = 128,
                         .established_bytes          = 2U * 1024U * 1024U,
                         .established_charge         = 8U * 1024U * 1024U,
                         .established_entries        = 1024,
                         .opening_deadline_ms        = 5000,
.backend_connect_deadline_ms = 5000,
                         .tls_handshake_deadline_ms  = 10000,
                         .classification_deadline_ms = 5000,
                         .overall_deadline_ms        = 30000,
                         .max_opening_sessions       = 64,
                         .max_frame_body             = kRdpMaxFrameBody,
                         .max_handshake_padding      = 0,
                         .session_preauth_charge     = 4U * 1024U * 1024U,
                         .session_established_charge = 32U * 1024U * 1024U,
                         .listener_opening_charge    = 64U * 1024U * 1024U,
                         .process_opening_sessions   = 1024};
}

bool rdpConfigParseLimits(const cJSON *settings, const char *node, rdp_limits_t *limits)
{
    rdpLimitsSetDefaults(limits);
    const cJSON *obj = cJSON_GetObjectItemCaseSensitive(settings, "limits");
    if (obj == NULL)
    {
        return true;
    }
    static const char *const allowed[] = {"max-opening-bytes",       "precommit-bytes",   "precommit-charge",
                                          "precommit-entries",       "established-bytes", "established-charge",
                                          "established-entries",     "opening-deadline-ms", "backend-connect-deadline-ms",
                                          "tls-handshake-deadline-ms", "classification-deadline-ms",
                                          "overall-deadline-ms",     "max-opening-sessions",
                                          "max-frame-body",          "handshake-padding", "session-preauth-charge", "session-established-charge",
                                          "listener-opening-charge", "process-opening-sessions"};
    if (! rdpConfigCheckKeys(obj, allowed, ARRAY_SIZE(allowed), node, "limits") || obj->child == NULL)
    {
        if (obj->child == NULL)
        {
            LOGF("%s: limits must not be empty (omit it to use the defaults)", node);
        }
        return false;
    }
    return rdpConfigOptionalU32(obj, "max-opening-bytes", node, 64, 65535, limits->max_opening_bytes,
                                &limits->max_opening_bytes) &&
           rdpConfigOptionalU32(obj, "precommit-bytes", node, 4096, 256U * 1024U, limits->precommit_bytes,
                                &limits->precommit_bytes) &&
           rdpConfigOptionalU32(obj, "precommit-charge", node, 4096, 1024U * 1024U, limits->precommit_charge,
                                &limits->precommit_charge) &&
           rdpConfigOptionalU32(obj, "precommit-entries", node, 1, 128, limits->precommit_entries,
                                &limits->precommit_entries) &&
           rdpConfigOptionalU32(obj, "established-bytes", node, 4096, 2U * 1024U * 1024U, limits->established_bytes,
                                &limits->established_bytes) &&
           rdpConfigOptionalU32(obj, "established-charge", node, 4096, 8U * 1024U * 1024U, limits->established_charge,
                                &limits->established_charge) &&
           rdpConfigOptionalU32(obj, "established-entries", node, 1, 1024, limits->established_entries,
                                &limits->established_entries) &&
           rdpConfigOptionalU32(obj, "opening-deadline-ms", node, 100, 60000, limits->opening_deadline_ms,
                                &limits->opening_deadline_ms) &&
           rdpConfigOptionalU32(obj, "backend-connect-deadline-ms", node, 100, 60000, limits->backend_connect_deadline_ms,
&limits->backend_connect_deadline_ms) &&
rdpConfigOptionalU32(obj, "tls-handshake-deadline-ms", node, 100, 60000, limits->tls_handshake_deadline_ms,
                                &limits->tls_handshake_deadline_ms) &&
           rdpConfigOptionalU32(obj, "classification-deadline-ms", node, 100, 60000,
                                limits->classification_deadline_ms, &limits->classification_deadline_ms) &&
           rdpConfigOptionalU32(obj, "overall-deadline-ms", node, 1000, 300000, limits->overall_deadline_ms,
                                &limits->overall_deadline_ms) &&
           rdpConfigOptionalU32(obj, "max-opening-sessions", node, 1, 1000000, limits->max_opening_sessions,
                                &limits->max_opening_sessions) &&
           rdpConfigOptionalU32(obj, "max-frame-body", node, kRdpMinFrameBody, kRdpMaxFrameBody,
                                limits->max_frame_body, &limits->max_frame_body) &&
           rdpConfigOptionalU32(obj, "handshake-padding", node, 0, kRdpMaxHandshakePadding,
                                limits->max_handshake_padding, &limits->max_handshake_padding) &&
           rdpConfigOptionalU32(obj, "session-preauth-charge", node, 65536, 4U * 1024U * 1024U,
                                limits->session_preauth_charge, &limits->session_preauth_charge) &&
           rdpConfigOptionalU32(obj, "session-established-charge", node, 65536, 32U * 1024U * 1024U,
                                limits->session_established_charge, &limits->session_established_charge) &&
           rdpConfigOptionalU32(obj, "listener-opening-charge", node, 65536, 64U * 1024U * 1024U,
                                limits->listener_opening_charge, &limits->listener_opening_charge) &&
           rdpConfigOptionalU32(obj, "process-opening-sessions", node, 1, 1000000, limits->process_opening_sessions,
                                &limits->process_opening_sessions);
}

void rdpOpeningGateInit(rdp_opening_gate_t *gate, uint32_t maximum, size_t charge_maximum)
{
    atomic_store(&gate->active, 0);
    atomic_store(&gate->charge, 0);
    gate->maximum        = maximum;
    gate->charge_maximum = charge_maximum;
}

bool rdpOpeningGateReserve(rdp_opening_gate_t *gate, size_t amount)
{
    const size_t previous = atomic_fetch_add(&gate->charge, amount);
    if (amount > gate->charge_maximum || previous > gate->charge_maximum - amount)
    {
        atomic_fetch_sub(&gate->charge, amount);
        return false;
    }
    return true;
}

void rdpOpeningGateRelease(rdp_opening_gate_t *gate, size_t amount)
{
    const size_t previous = atomic_fetch_sub(&gate->charge, amount);
    assert(previous >= amount);
    discard previous;
}

static atomic_uint gProcessAdmission;

bool rdpProcessAdmissionTryEnter(uint32_t maximum)
{
    const unsigned int previous = atomic_fetch_add(&gProcessAdmission, 1);
    if (previous >= maximum)
    {
        atomic_fetch_sub(&gProcessAdmission, 1);
        return false;
    }
    return true;
}

void rdpProcessAdmissionLeave(void)
{
    const unsigned int previous = atomic_fetch_sub(&gProcessAdmission, 1);
    assert(previous > 0);
    discard previous;
}

unsigned int rdpProcessAdmissionActive(void)
{
    return atomic_load(&gProcessAdmission);
}

bool rdpOpeningGateTryEnter(rdp_opening_gate_t *gate)
{
    const unsigned int previous = atomic_fetch_add(&gate->active, 1);
    if (previous >= gate->maximum)
    {
        atomic_fetch_sub(&gate->active, 1);
        return false;
    }
    return true;
}

void rdpOpeningGateLeave(rdp_opening_gate_t *gate)
{
    const unsigned int previous = atomic_fetch_sub(&gate->active, 1);
    assert(previous > 0);
    discard previous;
}

bool rdpConfigParseShaping(const cJSON *settings, const char *node, const rdp_limits_t *limits, rdp_shaping_t *out)
{
    *out = (rdp_shaping_t) {0};
    const cJSON *obj = cJSON_GetObjectItemCaseSensitive(settings, "shaping");
    if (obj == NULL)
    {
        return true;
    }
    static const char *const allowed[] = {"handshake-padding-max", "pad-frame-max-bytes", "pad-percent",
                                          "max-added-bytes"};
    if (! cJSON_IsObject(obj) || obj->child == NULL ||
        ! rdpConfigCheckKeys(obj, allowed, ARRAY_SIZE(allowed), node, "shaping"))
    {
        LOGF("%s: shaping must be a non-empty object (omit it to disable shaping)", node);
        return false;
    }
    rdp_shaping_t s = {.enabled = true, .pad_percent = 25, .max_added_bytes = 1024U * 1024U};
    if (! rdpConfigOptionalU32(obj, "handshake-padding-max", node, 0, kRdpMaxHandshakePadding, 0,
                               &s.handshake_padding_max) ||
        ! rdpConfigOptionalU32(obj, "pad-frame-max-bytes", node, 0, kRdpMaxPadBody, 0, &s.pad_frame_max) ||
        ! rdpConfigOptionalU32(obj, "pad-percent", node, 1, 100, s.pad_percent, &s.pad_percent) ||
        ! rdpConfigOptionalU32(obj, "max-added-bytes", node, 1, 16U * 1024U * 1024U, s.max_added_bytes,
                               &s.max_added_bytes))
    {
        return false;
    }
    if (s.handshake_padding_max == 0 && s.pad_frame_max == 0)
    {
        LOGF("%s: shaping enables nothing (set handshake-padding-max or pad-frame-max-bytes)", node);
        return false;
    }
    if (cJSON_GetObjectItemCaseSensitive(obj, "handshake-padding-max") != NULL && limits->max_handshake_padding != 0)
    {
        LOGF("%s: shaping.handshake-padding-max conflicts with limits.handshake-padding", node);
        return false;
    }
    *out = s;
    return true;
}

size_t rdpShapingMakePad(const rdp_shaping_t *shaping, uint32_t frame_limit, size_t *added, bool congested,
                         uint8_t *frame)
{
    if (! shaping->enabled || shaping->pad_frame_max == 0 || congested)
    {
        return 0;
    }
    uint32_t dice = 0;
    getRandomBytes((uint8_t *) &dice, sizeof(dice));
    if (dice % 100U >= shaping->pad_percent)
    {
        return 0;
    }
    uint32_t max_body = shaping->pad_frame_max;
    if (max_body > frame_limit)
    {
        max_body = frame_limit;
    }
    uint32_t body = 0;
    getRandomBytes((uint8_t *) &body, sizeof(body));
    body = 1U + body % max_body;
    const size_t total = kRdpFrameHeaderSize + body;
    if (total > shaping->max_added_bytes || *added > shaping->max_added_bytes - total)
    {
        return 0;
    }
    rdpFrameWriteHeader(frame, kRdpFramePad, body);
    getRandomBytes(frame + kRdpFrameHeaderSize, body);
    *added += total;
    return total;
}
