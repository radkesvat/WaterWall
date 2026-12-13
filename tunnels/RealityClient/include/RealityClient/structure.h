#pragma once

#include "RealityCommon/reality_v2.h"
#include "TlsClient/interface.h"
#include "wwapi.h"

typedef struct realityclient_tstate_s
{
    uint32_t algorithm;
    uint8_t  root_key[kRealityV2KeySize];

    node_t    tls_node;
    cJSON    *tls_settings;
    tunnel_t *tls_tunnel;
} realityclient_tstate_t;

typedef enum realityclient_phase_e
{
    kRealityClientPhaseTlsHandshake = 0,
    kRealityClientPhaseTls13AwaitAck,
    kRealityClientPhaseRealityActive,
    kRealityClientPhaseTerminal,
} realityclient_phase_t;

typedef struct realityclient_lstate_s
{
    buffer_stream_t read_stream;
    buffer_stream_t handoff_stream;
    /* One synchronous input can bypass the queue. An active queued head
     * remains charged until we release its storage. */
    sbuf_t                     *pending_active;
    buffer_budget_t             pending_budget;
    buffer_budget_reservation_t pending_reservation;
    buffer_queue_t              pending_up;

    uint8_t                     session_id[kRealityV2SessionIdSize];
    uint8_t                     c2s_key[kRealityV2KeySize];
    uint8_t                     s2c_key[kRealityV2KeySize];
    uint8_t                     c2s_iv[kRealityV2IvSize];
    uint8_t                     s2c_iv[kRealityV2IvSize];
    reality_v2_record_profile_t record_profile;
    uint64_t                    c2s_send_seq;
    uint64_t                    s2c_recv_seq;
    uint64_t                    tls12_next_write_sequence;
    uint16_t                    tls_version;

    realityclient_phase_t phase;
    bool                  session_keys_ready : 1;
    bool                  tls12_sequences_valid : 1;
    bool                  handoff_request_sent : 1;
    bool                  handoff_ack_authenticated : 1;
    bool                  handoff_confirm_sent : 1;
    bool                  handoff_cover_consume_in_progress : 1;
    bool                  handoff_completion_in_progress : 1;

    bool plaintext_producer_paused : 1; // Local plaintext FIFO/protocol hold.
    bool next_paused : 1;               // Independent received pressure toward prev.
    bool upstream_send_in_progress : 1;
} realityclient_lstate_t;

typedef enum realityclient_read_result_e
{
    kRealityFrameNeedMore,
    kRealityFrameOk,
    kRealityFrameInvalid,
} realityclient_read_result_t;

enum
{
    kRealityClientMaxFramePrefixSize = kRealityV2TlsRecordHeaderSize + kRealityV2MaxVisiblePrefixSize,
    kRealityClientPendingBytes       = 2U * 1024U * 1024U,
    kRealityClientPendingCharge      = 8U * 1024U * 1024U,
};

WW_EXPORT void         realityclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *realityclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t realityclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void realityclientTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);

void realityclientTunnelUpStreamInit(tunnel_t *t, line_t *l);
void realityclientTunnelUpStreamEst(tunnel_t *t, line_t *l);
void realityclientTunnelUpStreamFinish(tunnel_t *t, line_t *l);
void realityclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void realityclientTunnelUpStreamPause(tunnel_t *t, line_t *l);
void realityclientTunnelUpStreamResume(tunnel_t *t, line_t *l);

void realityclientTunnelDownStreamInit(tunnel_t *t, line_t *l);
void realityclientTunnelDownStreamEst(tunnel_t *t, line_t *l);
void realityclientHandshakeReady(tunnel_t *t, line_t *l);
void realityclientTunnelDownStreamFinish(tunnel_t *t, line_t *l);
void realityclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void realityclientTunnelDownStreamPause(tunnel_t *t, line_t *l);
void realityclientTunnelDownStreamResume(tunnel_t *t, line_t *l);

void realityclientLinestateInitialize(realityclient_lstate_t *ls, buffer_pool_t *pool);
void realityclientLinestateDestroy(realityclient_lstate_t *ls);
void realityclientTunnelstateDestroy(realityclient_tstate_t *ts);

sbuf_t *realityclientEncryptFrame(tunnel_t *t, line_t *l, uint8_t record_kind, const uint8_t *plaintext,
                                  uint32_t plaintext_len);
bool    realityclientProcessDownstream(tunnel_t *t, line_t *l, sbuf_t *buf);
bool    realityclientSendHandoffControl(tunnel_t *t, line_t *l, uint8_t record_kind);
bool    realityclientProcessHandoffDownstream(tunnel_t *t, line_t *l, sbuf_t *buf);
bool    realityclientFlushPendingUpstream(tunnel_t *t, line_t *l);
void    realityclientCloseLineBidirectional(tunnel_t *t, line_t *l);
void    realityclientFailAuthenticated(tunnel_t *t, line_t *l);
void    realityclientHandlePeerAlert(tunnel_t *t, line_t *l, uint8_t alert);
