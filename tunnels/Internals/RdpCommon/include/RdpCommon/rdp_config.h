#pragma once

#include "wwapi.h"

/* Strict settings helpers shared by RdpClient and RdpServer. */

/* RdpClient-only ClientHello shaping. Every empty/NULL/false member keeps the TLS provider's default.
 * It changes only what the client advertises; which suite/group the server may choose is still limited by the
 * profile's tls12_ciphers and the library's own support, so nothing here widens what a connection accepts. */
typedef struct rdp_client_hello_s
{
    const char     *groups; /* provider group list, e.g. "X25519:P-256" (order = preference and wire order) */
    const uint16_t *sigalgs;
    size_t          sigalg_count; /* signature_algorithms wire values, wire order */
    const uint16_t *tls13_ciphers;
    size_t          tls13_cipher_count; /* TLS 1.3 suite IDs advertised, wire order */
    const uint16_t *tls12_ciphers;
    size_t          tls12_cipher_count; /* TLS 1.2 suite IDs advertised, wire order (accepted set: tls12_ciphers string) */
    const uint16_t *extension_order;
    size_t          extension_count; /* extension types placed first, in this order */
    const uint8_t  *ec_point_formats;
    size_t          ec_point_format_count;
    bool            session_ticket; /* advertise the (empty) session_ticket extension; resumption stays off */
} rdp_client_hello_t;

typedef struct rdp_wire_profile_s
{
    const char *name;
    uint32_t    offered_protocols; /* RDP_NEG_REQ requestedProtocols of the private client */
    int         tls_min_version;   /* TLS1_2_VERSION or TLS1_3_VERSION wire value */
    int         tls_max_version;
    const char *tls12_ciphers;
    const char *tls_groups; /* server key-exchange group preference (NULL: provider default) */
    bool        validated; /* false: logged as unvalidated */
    rdp_client_hello_t client; /* RdpClient only; all-zero = provider default hello */
} rdp_wire_profile_t;

const rdp_wire_profile_t *rdpWireProfileFind(const char *name);

/* Rejects any member of `object` that is not listed in `allowed`, and any
 * repeated member. `scope` is used only for the diagnostic. */
bool rdpConfigCheckKeys(const cJSON *object, const char *const *allowed, size_t allowed_count, const char *node,
                        const char *scope);

/* Required nested object / string / limited integer helpers. All log on failure. */
const cJSON *rdpConfigRequireObject(const cJSON *parent, const char *key, const char *node);
bool         rdpConfigRequireString(const cJSON *parent, const char *key, const char *node, const char **out);
bool         rdpConfigOptionalU32(const cJSON *parent, const char *key, const char *node, uint32_t minimum,
                                  uint32_t maximum, uint32_t default_value, uint32_t *out);

/* 64 lowercase/uppercase hex characters -> 32 bytes. */
bool rdpConfigParseHex32(const char *hex, uint8_t out[32]);
/* File holding exactly 64 hex characters plus optional trailing whitespace. */
bool rdpConfigLoadKeyFile(const char *path, uint8_t out[32]);

/* The shared shared bounds. `limits` may override a subset. */
typedef struct rdp_limits_s
{
    uint32_t max_opening_bytes;       /* retained cleartext opening, per direction */
    uint32_t precommit_bytes;         /* pending pre-commit application bytes (client) */
    uint32_t precommit_charge;
    uint32_t precommit_entries;
    uint32_t established_bytes;       /* 2 MiB logical */
    uint32_t established_charge;      /* 8 MiB charge */
    uint32_t established_entries;
    uint32_t opening_deadline_ms;     /* from Init to completing the cleartext prelude */
    uint32_t backend_connect_deadline_ms; /* fallback: backend connect + Connection Confirm */
    uint32_t tls_handshake_deadline_ms;
    uint32_t classification_deadline_ms;
    uint32_t overall_deadline_ms;
    uint32_t max_opening_sessions;    /* per listener */
    uint32_t max_frame_body;          /* server maximum / client offer */
    uint32_t max_handshake_padding;
    uint32_t session_preauth_charge;     /* aggregate retained charge per session before commit (4 MiB) */
    uint32_t session_established_charge; /* aggregate retained charge per session after commit (32 MiB) */
    uint32_t listener_opening_charge;    /* aggregate retained charge of all opening sessions of a listener (64 MiB) */
    uint32_t process_opening_sessions;   /* process-wide opening-session admission budget */
} rdp_limits_t;

void rdpLimitsSetDefaults(rdp_limits_t *limits);
/* Parses the optional strict `limits` object over defaults. Absent = defaults. */
bool rdpConfigParseLimits(const cJSON *settings, const char *node, rdp_limits_t *limits);

/* Accounting of sessions that have not committed yet. */
typedef struct rdp_opening_gate_s
{
    atomic_uint   active;
    uint32_t      maximum;
    atomic_size_t charge; /* retained storage of the opening sessions, shared by every worker */
    size_t        charge_maximum;
} rdp_opening_gate_t;

void rdpOpeningGateInit(rdp_opening_gate_t *gate, uint32_t maximum, size_t charge_maximum);
/* Reserves additional retained charge (false: listener budget exhausted, nothing reserved). */
bool rdpOpeningGateReserve(rdp_opening_gate_t *gate, size_t amount);
void rdpOpeningGateRelease(rdp_opening_gate_t *gate, size_t amount);

/* Process-wide admission budget shared by every RdpServer/RdpClient listener. */
bool rdpProcessAdmissionTryEnter(uint32_t maximum);
void rdpProcessAdmissionLeave(void);
unsigned int rdpProcessAdmissionActive(void);
bool rdpOpeningGateTryEnter(rdp_opening_gate_t *gate);
void rdpOpeningGateLeave(rdp_opening_gate_t *gate);

/* Optional private-path shaping policy. Absent = disabled. Cover is
 * strictly bounded (per-frame size and per-session total), FIFO (appended after the
 * DATA it follows, never reordering payload) and suppressed while the path is congested. */
typedef struct rdp_shaping_s
{
    bool     enabled;
    uint32_t handshake_padding_max; /* 0..2048, replaces limits.handshake-padding when present */
    uint32_t pad_frame_max;         /* 0 = no PAD frames, else 1..4096 body bytes */
    uint32_t pad_percent;           /* chance (1..100) that a DATA frame is followed by one PAD frame */
    uint32_t max_added_bytes;       /* per-session total of PAD frames incl. headers (cover budget) */
} rdp_shaping_t;

/* Strict parse: unknown/duplicate keys, wrong types, null/false/{} and ranges are errors. */
bool rdpConfigParseShaping(const cJSON *settings, const char *node, const rdp_limits_t *limits, rdp_shaping_t *out);

/* Writes at most one PAD frame (header + random body) into frame[kRdpFrameHeaderSize + kRdpMaxPadBody].
 * Returns its total length, or 0 when none is due (disabled, congested, budget spent, dice).
 * *added is the session's running total and is only advanced when a frame is produced. */
size_t rdpShapingMakePad(const rdp_shaping_t *shaping, uint32_t frame_limit, size_t *added, bool congested,
                         uint8_t *frame);
