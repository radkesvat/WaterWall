#pragma once

#include "ikcp.h"
#include "ww_fec.h"
#include "wwapi.h"

/* Explicit network-order envelope. Never cast datagrams to a C structure. */
enum
{
    kKcpWireMagic         = 0x57574b43U, /* WWKC */
    kKcpEnvelopeSize      = 40,
    kKcpSettingsSize      = 8,
    kKcpNonceSize         = 16,
    kKcpHello             = 1,
    kKcpChallenge         = 2,
    kKcpConfirm           = 3,
    kKcpReady             = 4,
    kKcpWirePacket        = 5,
    kKcpWireFec           = 6,
    kKcpFrameData         = 0,
    kKcpFramePing         = 0xf0,
    kKcpFrameClose        = 0xff,
    kKcpDefaultCloseMs    = 30000,
    kKcpHandshakeRetryMs  = 250,
    kKcpMaximumSessions   = 64,
    kKcpMaximumPacketSize = 64000,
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
/* Returns NULL only for unrepresentable packet geometry. */
bool    kcpWireEncode(uint8_t *packet, size_t capacity, uint8_t kind, const uint8_t client[kKcpNonceSize],
                      const uint8_t server[kKcpNonceSize], const uint8_t *body, size_t body_len);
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
    uint16_t       send_mtu; /* Outgoing IPv4 + UDP + envelope + optional FEC + KCP budget. */
    bool           fec_enabled;
    uint8_t        fec_data_shards;
    uint8_t        fec_parity_shards;
    bool           kcp_nodelay;
    bool           kcp_no_congestion_control;
    int            kcp_interval_ms;
    int            kcp_resend;
    int            kcp_ack_batch;
    int            kcp_send_window;
    int            kcp_recv_window;
    int            kcp_initial_cwnd;
    int            kcp_rx_minrto_ms;
    int            kcp_send_buffer_limit;
    uint32_t       ping_interval_ms;
    uint32_t       no_recv_timeout_ms;
    uint32_t       close_drain_timeout_ms;
    buffer_pool_t *pool;               /* Owner worker, outlives the session. */
    wloop_t       *loop;               /* NULL permits deterministic explicit Tick calls. */
    uint64_t (*now)(void *clock_user); /* NULL uses loop's monotonic clock. */
    void *clock_user;
} kcp_config_t;

typedef struct kcp_callbacks_s
{
    /* Payload and emit transfer the entire buffer on every return. */
    void (*emit)(void *user, sbuf_t *packet);
    void (*payload)(void *user, sbuf_t *payload);
    void (*peer_close)(void *user);
    void (*pressure)(void *user, bool paused);
    /* terminal may release the owner's reference; destroy_user runs at final release. */
    void (*terminal)(void *user, kcp_result_t result);
    void (*destroy_user)(void *user);
} kcp_callbacks_t;

int kcpProtocolMtu(const kcp_config_t *config);
/* Create owns one reference. False client means pre-negotiated server session. */
kcp_session_t *kcpSessionCreate(const kcp_config_t *config, const kcp_callbacks_t *callbacks, void *user, bool client,
                                const uint8_t client_nonce[kKcpNonceSize], const uint8_t server_nonce[kKcpNonceSize],
                                const kcp_settings_t *accepted);
void           kcpSessionRetain(kcp_session_t *session);
void           kcpSessionRelease(kcp_session_t *session);
/* Start after the neighboring transport Init has safely returned. */
void kcpSessionStart(kcp_session_t *session);
/* Server startup gate: no KCP output/delivery until the service Init is safe. */
void kcpSessionSetReady(kcp_session_t *session);
void kcpSessionSend(kcp_session_t *session, sbuf_t *payload);
/* Input takes ownership of the complete outer datagram. Identity is checked before FEC/KCP. */
void kcpSessionInput(kcp_session_t *session, sbuf_t *packet);
/* Publish closing before calling the detached application's hook, then drain if still alive. */
void kcpSessionAppFinish(kcp_session_t *session, void (*before_drain)(void *user));
void kcpSessionAbort(kcp_session_t *session, kcp_result_t result);
void kcpSessionTick(kcp_session_t *session, uint64_t now);
void kcpSessionQuiesce(kcp_session_t *session);
bool kcpSessionIsAlive(const kcp_session_t *session);
bool kcpSessionIsReady(const kcp_session_t *session);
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
