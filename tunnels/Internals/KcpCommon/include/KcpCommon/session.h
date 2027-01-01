#pragma once

#include "../../../session_output_result.h"
#include "KcpCommon/settings.h"
#include "ikcp.h"
#include "ww_fec.h"
#include "wwapi.h"

/* Explicit network-order envelope. Never cast datagrams to a C structure. */
enum
{
    kKcpWireMagic        = 0x57574b43U, /* WWKC */
    kKcpSettingsSize     = 8,
    kKcpNonceSize        = 16,
    kKcpHello            = 1,
    kKcpChallenge        = 2,
    kKcpConfirm          = 3,
    kKcpReady            = 4,
    kKcpWirePacket       = 5,
    kKcpWireFec          = 6,
    kKcpFrameData        = 0,
    kKcpFramePing        = 0xf0,
    kKcpFrameClose       = 0xff,
    kKcpHandshakeRetryMs = 250,
    kKcpMaximumSessions  = 64,
    kKcpInputByteLimit   = 2 * 1024 * 1024,
    kKcpInputChargeLimit = 8 * 1024 * 1024,
    kKcpFlightChargeSlack = (kKcpInputChargeLimit - kKcpInputByteLimit) / kKcpDefaultMaxDatagrams,
};

typedef struct kcp_settings_s
{
    uint32_t close_ms;
    uint8_t  data_shards; /* Both zero means FEC disabled. */
    uint8_t  parity_shards;
} kcp_settings_t;

typedef struct kcp_wire_s
{
    uint8_t        kind;
    uint8_t        client_nonce[kKcpNonceSize];
    uint8_t        server_nonce[kKcpNonceSize];
    const uint8_t *body; /* Borrowed from decoded packet. */
    size_t         body_len;
} kcp_wire_t;

bool     kcpWireDecode(const uint8_t *packet, size_t size, kcp_wire_t *wire);
bool     kcpSettingsDecode(const uint8_t *body, size_t size, kcp_settings_t *settings);
void     kcpSettingsEncode(uint8_t body[kKcpSettingsSize], const kcp_settings_t *settings);
bool     kcpSettingsEqual(const kcp_settings_t *a, const kcp_settings_t *b);
bool     kcpNonceIsZero(const uint8_t nonce[kKcpNonceSize]);
void     kcpNonceGenerate(uint8_t nonce[kKcpNonceSize]);
uint64_t kcpDeadline(uint64_t start, uint32_t interval);
bool     kcpWireEncode(uint8_t *packet, size_t capacity, uint8_t kind, const uint8_t client[kKcpNonceSize],
                       const uint8_t server[kKcpNonceSize], const uint8_t *body, size_t body_len);
/* Consumes a nested carrier datagram. Only the returned buffer remains owned. */
WW_MUST_USE sbuf_t *kcpCompactWireInput(buffer_pool_t *pool, sbuf_t *packet);
/* Buffer constructors return NULL only for unrepresentable packet geometry. */
sbuf_t *kcpWireCreate(buffer_pool_t *pool, uint8_t kind, const uint8_t client[kKcpNonceSize],
                      const uint8_t server[kKcpNonceSize], const uint8_t *body, size_t body_len);
sbuf_t *kcpControlCreate(buffer_pool_t *pool, uint8_t kind, const uint8_t client[kKcpNonceSize],
                         const uint8_t server[kKcpNonceSize], const kcp_settings_t *settings);

typedef struct kcp_session_s kcp_session_t;
typedef enum kcp_result_e
{
    kKcpConfirmed,
    kKcpPeerDrained,
    kKcpUnconfirmed,
    kKcpAborted,
    kKcpProtocolFailure,
    kKcpIdleTimeout,
    kKcpHandshakeTimeout,
    kKcpCapacityFailure,
} kcp_result_t;

typedef struct kcp_config_s
{
    kcp_options_t  options;
    buffer_pool_t *pool;               /* Owner worker, outlives the session. */
    size_t        *carrier_receive_charge; /* Server-only excess above each session's private receive allowance. */
    struct session_output_s *output; /* Endpoint owning independent wakes, or NULL for a standalone driver. */
    wloop_t       *loop;               /* NULL permits deterministic explicit Tick calls. */
    uint64_t (*now)(void *clock_user); /* NULL uses loop's monotonic clock. */
    void *clock_user;
} kcp_config_t;

typedef struct kcp_callbacks_s
{
    /* A line-backed endpoint checks its live links once per driver entry. */
    bool (*admit)(void *user);
    /* A wait leaves the record in KCP. Only a stream reply to a departed
     * reader can be consumed without delivery. */
    session_output_result_t (*check_output)(void *user, bool wire, unsigned sent);
    /* Payload and emit transfer the entire buffer on every return. */
    void (*emit)(void *user, sbuf_t *packet);
    void (*payload)(void *user, sbuf_t *payload);
    /* Return false only if an earlier local Finish must first drain its input. */
    bool (*peer_close)(void *user);
    void (*pressure)(void *user, bool paused);
    /* terminal may release the owner's reference; destroy_user runs at final release. */
    void (*terminal)(void *user, kcp_result_t result);
    void (*destroy_user)(void *user);
} kcp_callbacks_t;

/* Create owns one reference. False client means pre-negotiated server session. */
kcp_session_t *kcpSessionCreate(const kcp_config_t *config, const kcp_callbacks_t *callbacks, void *user, bool client,
                                const uint8_t client_nonce[kKcpNonceSize], const uint8_t server_nonce[kKcpNonceSize],
                                const kcp_settings_t *accepted);
void           kcpSessionRetain(kcp_session_t *session);
void           kcpSessionRelease(kcp_session_t *session);
/* Start after the neighboring transport Init has safely returned. */
void kcpSessionStart(kcp_session_t *session);
/* Continue a staged batch after a deferred or blocked output. */
void kcpSessionContinue(void *session);
/* Server startup gate: no KCP output/delivery until the service Init is safe. */
void kcpSessionSetReady(kcp_session_t *session);
void kcpSessionSend(kcp_session_t *session, sbuf_t *payload);
/* Input takes ownership of the complete outer datagram. Identity is checked before FEC/KCP. */
void kcpSessionInput(kcp_session_t *session, sbuf_t *packet);
/* The endpoint has detached the application. Drain from the original deadline. */
void kcpSessionAppFinish(kcp_session_t *session, uint64_t submitted_ms);
void kcpSessionAbort(kcp_session_t *session, kcp_result_t result);
void kcpSessionTick(kcp_session_t *session, uint64_t now);
/* Worker quiescence has closed dispatch and canceled managed wakes.
 * Disarm the raw engine timer. Only abort and release remain after this point. */
void kcpSessionDisarmTimer(kcp_session_t *session);
bool kcpSessionIsAlive(const kcp_session_t *session);
bool kcpSessionIsReady(const kcp_session_t *session);
/* At carrier Finish only. The endpoint must also check for writes still in WW. */
bool kcpSessionCanFinishReader(const kcp_session_t *session);
/* Local KCP producer hold; published before the pressure callback. */
bool                  kcpSessionIsPressured(const kcp_session_t *session);
const kcp_settings_t *kcpSessionSettings(const kcp_session_t *session);
const uint8_t        *kcpSessionClientNonce(const kcp_session_t *session);
const uint8_t        *kcpSessionServerNonce(const kcp_session_t *session);
/* Read-only diagnostics for focused fixtures. */
ikcpcb  *kcpSessionControlBlock(kcp_session_t *session);
uint64_t kcpSessionSendDeadline(const kcp_session_t *session);
uint64_t kcpSessionRetentionDeadline(const kcp_session_t *session);
bool     kcpSessionCloseConfirmed(const kcp_session_t *session);
