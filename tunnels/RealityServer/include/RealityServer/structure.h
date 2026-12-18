#pragma once

#include "RealityCommon/reality_v2.h"
#include "wwapi.h"

typedef enum realityserver_mode_e
{
    kRealityServerModePending,
    kRealityServerModeHandoffAwaitBoundary,
    kRealityServerModeHandoffAwaitConfirm,
    kRealityServerModeAuthorized,
    kRealityServerModeVisitor,
} realityserver_mode_t;

enum realityserver_gcm_nonce_policy_e
{
    kRealityServerGcmNoncePolicyAuto = 1,
    kRealityServerGcmNoncePolicySequence,
    kRealityServerGcmNoncePolicyCounter,
    kRealityServerGcmNoncePolicyRandom,
};

typedef struct realityserver_worker_s
{
    struct realityserver_lstate_s *visitors;
    bool                           quiescing;
} realityserver_worker_t;

typedef struct realityserver_tstate_s
{
    uint32_t algorithm;
    uint32_t max_sniffing_attempts;
    uint8_t  tls12_gcm_server_nonce_policy;
    uint8_t  root_key[kRealityV2KeySize];

    node_t   *destination_node;
    tunnel_t *destination_tunnel;
    realityserver_worker_t *workers;
    wid_t                   workers_count;
} realityserver_tstate_t;

enum realityserver_tls_parser_role_e
{
    kRealityServerTlsParserClientHello,
    kRealityServerTlsParserServerHello,
};

typedef struct realityserver_tls_parser_s
{
    uint8_t  record_header[kRealityV2TlsRecordHeaderSize];
    uint8_t  handshake_header[4];
    uint8_t *handshake_body;
    uint32_t record_remaining;
    uint32_t handshake_length;
    uint32_t handshake_received;
    uint8_t  record_header_length;
    uint8_t  record_type;
    uint8_t  handshake_header_length;
    uint8_t  handshake_type;
    uint8_t  role;
    bool     complete;
    bool     failed;
} realityserver_tls_parser_t;

typedef struct realityserver_tls_capture_s
{
    reality_v2_handshake_binding_t binding;
    uint16_t                       client_legacy_version;
    bool                           client_ready;
    bool                           server_ready;
} realityserver_tls_capture_t;

typedef struct realityserver_tls12_record_tracker_s
{
    reality_v2_record_profile_t profile;
    uint8_t                     record_header[kRealityV2TlsRecordHeaderSize];
    uint8_t                     explicit_nonce[kRealityV2Tls12GcmPrefixSize];
    uint64_t                    next_sequence;
    uint64_t                    last_record_sequence;
    uint64_t                    last_explicit_nonce;
    uint32_t                    record_remaining;
    uint32_t                    record_body_len;
    uint32_t                    explicit_nonce_sample_count;
    uint8_t                     record_header_length;
    uint8_t                     explicit_nonce_length;
    uint8_t                     record_type;
    uint8_t                     ccs_value;
    bool                        protected_epoch;
    bool                        current_record_protected;
    bool                        last_record_was_protected;
    bool                        saw_protected_record;
    bool                        sequence_pattern;
    bool                        counter_pattern;
    bool                        failed;
    bool                        frozen;
} realityserver_tls12_record_tracker_t;

/*
 * Tracks only the public TLS record envelope on the cover destination's
 * downstream stream.  It deliberately does not attempt to decrypt or
 * interpret protected TLS 1.3 content.
 */
typedef struct realityserver_tls_record_boundary_tracker_s
{
    uint8_t  record_header[kRealityV2TlsRecordHeaderSize];
    uint32_t record_remaining;
    uint8_t  record_header_length;
    bool     failed;
} realityserver_tls_record_boundary_tracker_t;

typedef struct realityserver_lstate_s
{
    tunnel_t *owner;
    line_t   *line;
    line_t   *peer;
    /* Only the owned visitor participates in this worker's inventory. */
    struct realityserver_lstate_s              *visitor_next;
    struct realityserver_lstate_s             **visitor_link;
    wloop_deferred_t                            cover_resume;
    buffer_stream_t                             read_stream;
    realityserver_tls_parser_t                  client_hello_parser;
    realityserver_tls_parser_t                  server_hello_parser;
    realityserver_tls_capture_t                 tls_capture;
    realityserver_tls12_record_tracker_t        client_record_tracker;
    realityserver_tls12_record_tracker_t        server_record_tracker;
    realityserver_tls_record_boundary_tracker_t destination_record_boundary;
    reality_v2_record_profile_t                 record_profile;
    uint8_t                                     session_id[kRealityV2SessionIdSize];
    uint8_t                                     c2s_key[kRealityV2KeySize];
    uint8_t                                     s2c_key[kRealityV2KeySize];
    uint8_t                                     c2s_iv[kRealityV2IvSize];
    uint8_t                                     s2c_iv[kRealityV2IvSize];
    uint64_t                                    c2s_recv_seq;
    uint64_t                                    s2c_send_seq;
    uint64_t                                    client_tls_sequence_base;
    uint64_t                                    server_tls_sequence_base;
    uint64_t                                    server_gcm_counter_next;

    uint32_t             failed_candidates;
    uint32_t             handoff_tail_records;
    uint32_t             handoff_tail_bytes;
    realityserver_mode_t mode;
    uint8_t              server_gcm_nonce_policy;
    uint8_t              tls13_pre_request_cover_records_remaining;
    bool                 session_keys_ready : 1;
    bool                 protected_init_sent : 1;
    bool                 pending_protected_pause : 1;
    bool                 destination_init_sent : 1;
    bool                 destination_up_finished : 1;
    bool                 destination_downstream_cutoff : 1;
    bool                 handoff_request_authenticated : 1;
    bool                 handoff_ack_sent : 1;
    bool                 frontend_read_paused : 1;
    bool                 protected_read_paused : 1;
    bool                 terminal_closing : 1;
} realityserver_lstate_t;

static inline bool realityserverDownstreamIsOpen(const realityserver_lstate_t *ls)
{
    return ! ls->terminal_closing && (ls->mode == kRealityServerModeAuthorized ||
                                      (! ls->destination_downstream_cutoff && ! ls->destination_up_finished));
}

enum realityserver_frame_e
{
    kRealityServerTlsHeaderSize                       = kRealityV2TlsRecordHeaderSize,
    kRealityServerTlsChangeCipherSpec                 = 0x14,
    kRealityServerTlsAlert                            = 0x15,
    kRealityServerTlsHandshake                        = 0x16,
    kRealityServerTlsApplicationData                  = 0x17,
    kRealityServerTlsVersionMajor                     = 0x03,
    kRealityServerTlsVersionMinor                     = 0x03,
    kRealityServerMaxFramePrefixSize                  = kRealityServerTlsHeaderSize + kRealityV2MaxVisiblePrefixSize,
    kRealityServerMaxTlsRecordBody                    = kRealityV2MaxTlsRecordBody,
    kRealityServerDefaultSniffingAttempts             = 8,
    kRealityServerTls13PreRequestCoverRecordAllowance = 1,
    kRealityServerMaxHandoffTailRecords               = 8,
    kRealityServerMaxHandoffTailBytes =
        kRealityServerMaxHandoffTailRecords * (kRealityV2TlsRecordHeaderSize + kRealityV2MaxTlsRecordBody),
};

enum realityserver_tls_record_prefix_e
{
    kRealityServerTlsRecordPrefixInvalid,
    kRealityServerTlsRecordPrefixNeedMore,
    kRealityServerTlsRecordPrefixComplete,
};

enum
{
    kRealityServerTunnelStateSize = sizeof(realityserver_tstate_t),
    kRealityServerLineStateSize   = sizeof(realityserver_lstate_t)
};

WW_EXPORT void         realityserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *realityserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t realityserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void    realityserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void    realityserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void    realityserverRetireVisitor(tunnel_t *t, line_t *frontend);
void    realityserverVisitorFinished(tunnel_t *t, line_t *visitor);
line_t *realityserverFrontend(tunnel_t *t, line_t *source);
void realityserverTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);

void realityserverTunnelUpStreamInit(tunnel_t *t, line_t *l);
void realityserverTunnelUpStreamFinish(tunnel_t *t, line_t *l);
void realityserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void realityserverTunnelUpStreamPause(tunnel_t *t, line_t *l);
void realityserverTunnelUpStreamResume(tunnel_t *t, line_t *l);

void realityserverTunnelDownStreamEst(tunnel_t *t, line_t *l);
void realityserverTunnelDownStreamFinish(tunnel_t *t, line_t *l);
void realityserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void realityserverTunnelDownStreamPause(tunnel_t *t, line_t *l);
void realityserverTunnelDownStreamResume(tunnel_t *t, line_t *l);

void realityserverLinestateInitialize(realityserver_lstate_t *ls, buffer_pool_t *pool);
void realityserverCleanup(tunnel_t *t, line_t *l);
void realityserverLinestateDestroy(realityserver_lstate_t *ls);
void realityserverTunnelstateDestroy(realityserver_tstate_t *ts);

void realityserverTlsParserInitialize(realityserver_tls_parser_t *parser, uint8_t role);
void realityserverTlsParserDestroy(realityserver_tls_parser_t *parser);
enum realityserver_tls_record_prefix_e realityserverClassifyTlsRecordPrefix(const uint8_t *prefix,
                                                                            size_t         available_length);
bool realityserverTlsParserFeed(realityserver_tls_parser_t *parser, const uint8_t *data, size_t len,
                                realityserver_tls_capture_t *capture);
void realityserverTls12RecordTrackerInitialize(realityserver_tls12_record_tracker_t *tracker);
bool realityserverTls12RecordTrackerSetProfile(realityserver_tls12_record_tracker_t *tracker,
                                               const reality_v2_record_profile_t    *profile);
bool realityserverTls12RecordTrackerFeed(realityserver_tls12_record_tracker_t *tracker, const uint8_t *data,
                                         size_t len);
void realityserverTls12RecordTrackerFreeze(realityserver_tls12_record_tracker_t *tracker);
void realityserverTls12RecordTrackerDestroy(realityserver_tls12_record_tracker_t *tracker);
void realityserverTlsRecordBoundaryTrackerInitialize(realityserver_tls_record_boundary_tracker_t *tracker);
void realityserverTlsRecordBoundaryTrackerDestroy(realityserver_tls_record_boundary_tracker_t *tracker);
bool realityserverTlsRecordBoundaryTrackerIsAtBoundary(const realityserver_tls_record_boundary_tracker_t *tracker);
bool realityserverTlsRecordBoundaryTrackerFeed(realityserver_tls_record_boundary_tracker_t *tracker,
                                               const uint8_t *data, size_t len, bool stop_at_boundary,
                                               size_t *consumed);
bool realityserverResolveGcmNoncePolicy(uint8_t                                     configured_policy,
                                        const realityserver_tls12_record_tracker_t *server_tracker,
                                        uint8_t *resolved_policy, uint64_t *counter_next);
bool realityserverFreezeTlsCamouflage(realityserver_tstate_t *ts, realityserver_lstate_t *ls);

sbuf_t *realityserverEncryptFrame(tunnel_t *t, line_t *l, uint8_t record_kind, const uint8_t *plaintext,
                                  uint32_t plaintext_len);
bool    realityserverDecryptFrame(const realityserver_tstate_t *ts, realityserver_lstate_t *ls, sbuf_t *buf,
                                  reality_v2_record_descriptor_t descriptor, uint8_t *alert);
bool    realityserverForwardToDestination(tunnel_t *t, line_t *l, sbuf_t *buf);
bool    realityserverStartProtected(tunnel_t *t, line_t *l);
bool    realityserverHandleTls13PendingRecord(tunnel_t *t, line_t *l, sbuf_t *record);
bool    realityserverHandleTls13HandoffRecord(tunnel_t *t, line_t *l, sbuf_t *record);
bool    realityserverForwardFailedCandidate(tunnel_t *t, line_t *l, sbuf_t *record);
bool    realityserverProcessUpstream(tunnel_t *t, line_t *l, sbuf_t *buf);
bool    realityserverObserveDownstreamHandshake(tunnel_t *t, line_t *l, const uint8_t *data, size_t len);
bool    realityserverSendHandoffAckAtBoundary(tunnel_t *t, line_t *l);
void    realityserverCloseLineBidirectional(tunnel_t *t, line_t *l);
void    realityserverFailAuthenticated(tunnel_t *t, line_t *l);
void    realityserverHandlePeerAlert(tunnel_t *t, line_t *l, uint8_t alert);
void    realityserverHandleUpstreamFinish(tunnel_t *t, line_t *l);
void    realityserverHandleDownstreamFinish(tunnel_t *t, line_t *l);
