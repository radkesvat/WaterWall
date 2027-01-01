#pragma once

#include "wwapi.h"

#include "NextInitGate/next_init_gate.h"
#include "RdpCommon/rdp_config.h"
#include "RdpCommon/rdp_frame.h"
#include "RdpCommon/rdp_prelude.h"
#include "RdpCommon/rdp_private.h"
#include "RdpTlsEngine/rdp_tls_engine.h"

/*
 * RdpServer, standalone mode: TPKT/X.224 opening, genuine
 * TLS, then a single private authentication message. The protected `next` chain
 * is initialized exactly once, only after a valid, authorized proof.
 * With `fallback` an owned backend child line contacts the
 * Windows server during negotiation and either becomes a raw byte relay, an
 * independent-TLS record-preserving bridge, or is retired when the private
 * proof is accepted.
 */

enum
{
    kRdpServerMaxKeys       = 4096,
    kRdpServerMaxPrincipal  = 64,
    kRdpServerReadChunk     = 16384,
    kRdpServerClassifyCap   = kRdpEnvelopeMax + 16384
};

typedef struct rdpserver_key_s
{
    uint32_t key_id;
    uint8_t  psk[kRdpPskSize];
    bool     enabled;
    char     principal[kRdpServerMaxPrincipal + 1];
} rdpserver_key_t;

typedef struct rdpserver_lstate_s rdpserver_lstate_t;

/* Separate setup deadlines; each is cancelled when its stage completes. */
typedef enum rdpserver_timer_kind_e
{
    kRdpTimerOpening,  /* Init -> complete cleartext prelude */
    kRdpTimerConnect,  /* fallback: CR forwarded -> Connection Confirm from the backend */
    kRdpTimerFrontHs,  /* frontend TLS handshake */
    kRdpTimerBackHs,   /* backend TLS handshake */
    kRdpTimerClassify, /* CLASSIFYING (after every required TLS check) */
    kRdpTimerCount
} rdpserver_timer_kind_t;

typedef struct rdpserver_record_s
{
    uint8_t *data;
    size_t   length;
} rdpserver_record_t;

/* Ordered retained plaintext records: one entry per TLS record as read. */
typedef struct rdpserver_records_s
{
    rdpserver_record_t *items;
    size_t              count;
    size_t              capacity;
    size_t              bytes;
    size_t              charge; /* retained allocation charge (bytes rounded up + descriptor) */
} rdpserver_records_t;

typedef struct rdpserver_worker_s
{
    rdpserver_lstate_t *children; /* owned private-service child lines of this worker */
    bool                quiescing;
} rdpserver_worker_t;

typedef struct rdpserver_tstate_s
{
    SSL_CTX                  **ssl_contexts; /* one per worker */
    rdpserver_key_t           *keys;
    size_t                     key_count;
    uint8_t                    dummy_psk[kRdpPskSize]; /* verified against for unknown key ids */
    const rdp_wire_profile_t  *profile;
    rdp_limits_t               limits;
rdp_shaping_t              shaping;
    rdp_opening_gate_t         opening_gate;
    char                      *cert_file;
    char                      *key_file;
    char                      *keys_file;
    bool                       verbose;
    struct rdpserver_worker_s *workers; /* per-worker inventory of owned children */
    unsigned                   worker_count;

    /* fallback */
    bool       has_fallback;
    node_t    *fallback_node;
    tunnel_t  *fallback_entry; /* exact resolved branch entry for every backend callback */
    SSL_CTX  **client_contexts; /* backend TLS client contexts, one per worker */
    uint8_t   *leaf_der;       /* frontend leaf certificate, DER */
    size_t     leaf_der_length;
} rdpserver_tstate_t;

typedef enum rdpserver_phase_e
{
    kRdpServerOpening = 0, /* cleartext TPKT/X.224 prelude */
    kRdpServerBackendNegotiation, /* fallback: CR forwarded, waiting for Windows' CC */
    kRdpServerTlsHandshake,
    kRdpServerClassifying, /* TLS up; waiting for the first private message */
    kRdpServerRawPass,     /* un-intercepted mode selected by Windows: pure byte relay */
    kRdpServerBridge,      /* ordinary route is permanent: record-preserving relay */
    kRdpServerPrivate,     /* authorized; route permanent */
    kRdpServerClosing
} rdpserver_phase_t;

struct rdpserver_lstate_s
{
    tunnel_t *tunnel;
    line_t   *line;

    rdpserver_phase_t phase;

    rdp_prelude_reader_t reader;
    uint8_t             *cr; /* exact Connection Request, retained for P */
    size_t               cr_length;
    uint8_t             *cc; /* exact Connection Confirm sent to the frontend, retained for P */
    size_t               cc_length;

    rdp_tls_t    tls;
    uint8_t      exporter[kRdpExporterSize];
    rdp_digest_t prelude_hash;

    uint8_t *classify; /* bytes of the first private message, bounded */
    size_t   classify_length;

    rdp_frame_parser_t frames;
    size_t             pad_added; /* cover bytes emitted so far (shaping budget) */
uint32_t           frame_limit; /* max DATA body for frames we send */

    /* Frontend line: the owned private-service child, NULL until
     * authorization, NULL again once detached. */
    line_t   *child;
    bool      prev_paused; /* latest Pause/Resume from the frontend's previous node */

    /* Fallback (frontend line): owned backend child, its negotiation reader, the
     * independent backend TLS client leg and everything retained for replay. */
    line_t              *backend;
    rdp_prelude_reader_t breader;
    uint8_t             *held_front; /* frontend bytes coalesced after the CR (never sent into backend TLS) */
    size_t               held_front_length;
    uint8_t             *held_back; /* backend read-ahead coalesced after Windows' CC */
    size_t               held_back_length;
    rdp_tls_t            btls;
    bool                 btls_up;
    bool                 backend_verified; /* leaf equality + proof of possession done */
    bool                 front_ready;      /* frontend TLS done and bound */
    bool                 candidate_not_private;
    bool                 candidate_complete;
    rdp_envelope_view_t  candidate_view;
    rdpserver_records_t  front_records; /* original frontend records, replayed exactly once */
    rdpserver_records_t  back_records;  /* early backend application records */
    line_t              *retired_backend; /* ref held so a late callback of the retired backend can never see a recycled line */
bool                 back_paused;       /* latest Pause from the backend chain (downstream pressure, frontend-read direction) */
bool                 front_local_hold;  /* local pre-commit queue pressure, frontend-read direction */
bool                 back_local_hold;   /* local pre-commit queue pressure, backend-read direction */
bool                 front_hold_applied; /* Pause currently sent toward the frontend's previous node */
bool                 back_hold_applied;  /* Pause currently sent toward the backend chain */
bool                 bpumping;
    bool                 bdirty;

    /* Child line state (is_child): back reference to the borrowed frontend and
     * per-worker inventory links. The gate holds early input during next Init. */
    bool                is_child;
    bool                is_backend; /* owned fallback backend line */
    line_t             *front;
    rdpserver_lstate_t *inv_prev;
    rdpserver_lstate_t *inv_next;
    next_init_gate_t    gate;
    wtimer_t        *timers[kRdpTimerCount]; /* separate setup deadlines */
    wtimer_t        *overall_timer;

    bool process_slot_held; /* counts against the process-wide admission budget */
size_t gate_charge;     /* retained charge currently reserved from the listener budget */
bool gate_slot_held;    /* counts against the listener's opening budget */
    bool dirty;             /* input arrived while pumping: re-run before returning */
    bool pumping;           /* an outer pump is draining TLS: nested input only feeds the BIO */
    bool released;
};

enum
{
    kTunnelStateSize = sizeof(rdpserver_tstate_t),
    kLineStateSize   = sizeof(rdpserver_lstate_t)
};

WW_EXPORT void         rdpserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *rdpserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t rdpserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void rdpserverTunnelUpStreamInit(tunnel_t *t, line_t *l);
void rdpserverTunnelUpStreamFinish(tunnel_t *t, line_t *l);
void rdpserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void rdpserverTunnelUpStreamPause(tunnel_t *t, line_t *l);
void rdpserverTunnelUpStreamResume(tunnel_t *t, line_t *l);

void rdpserverTunnelDownStreamEst(tunnel_t *t, line_t *l);
void rdpserverTunnelDownStreamFinish(tunnel_t *t, line_t *l);
void rdpserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void rdpserverTunnelDownStreamPause(tunnel_t *t, line_t *l);
void rdpserverTunnelDownStreamResume(tunnel_t *t, line_t *l);

/* keys.c */
bool rdpserverLoadKeys(rdpserver_tstate_t *ts, const char *node_name);
void rdpserverTunnelstateDestroy(rdpserver_tstate_t *ts);
void rdpserverTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);

/* session.c */
bool rdpserverLinestateStart(tunnel_t *t, line_t *l, rdpserver_lstate_t *ls);
void rdpserverLinestateDestroy(rdpserver_lstate_t *ls);
bool rdpserverStillMine(tunnel_t *t, line_t *l);

/* records.c */
bool rdpserverRecordsAdd(rdpserver_records_t *r, const uint8_t *data, size_t length, const rdp_limits_t *limits);
void rdpserverRecordsFree(rdpserver_records_t *r);

/* fallback.c */
void rdpserverFeedFrontBytes(tunnel_t *t, line_t *l, const uint8_t *data, size_t length);
bool rdpserverFlushBackend(tunnel_t *t, line_t *l);
bool rdpserverBackendCreate(tunnel_t *t, line_t *l);
void rdpserverFallbackOnConnectionRequest(tunnel_t *t, line_t *l, sbuf_t *rest);
bool rdpserverFallbackDelegateMalformed(tunnel_t *t, line_t *l, sbuf_t *buf, size_t consumed);
bool rdpserverFallbackFrontendIngest(tunnel_t *t, line_t *l, sbuf_t *buf); /* true: consumed */
void rdpserverBackendPayload(tunnel_t *t, line_t *backend, sbuf_t *buf);
void rdpserverBackendFinish(tunnel_t *t, line_t *backend);
void rdpserverBackendPause(tunnel_t *t, line_t *backend, bool paused);
void rdpserverBackendPump(tunnel_t *t, line_t *l);
bool rdpserverBudgetCheck(tunnel_t *t, line_t *l, size_t extra);
void rdpserverBudgetSettle(tunnel_t *t, line_t *l);
void rdpserverApplyHolds(tunnel_t *t, line_t *l);
void rdpserverUpdateLocalHold(tunnel_t *t, line_t *l, bool frontend_side);
void rdpserverFallbackFrontPause(tunnel_t *t, line_t *l, bool paused);
void rdpserverCommitBridge(tunnel_t *t, line_t *l);
void rdpserverBridgeFrontData(tunnel_t *t, line_t *l, const uint8_t *data, size_t length);
bool rdpserverRetireBackend(tunnel_t *t, line_t *l);
void rdpserverFallbackDestroyState(rdpserver_lstate_t *ls);
bool rdpserverLeafMatches(rdpserver_tstate_t *ts, rdp_tls_t *btls);

/* shared with fallback.c (session.c) */
bool rdpserverFlushFront(tunnel_t *t, line_t *l);
bool rdpserverSendRawFront(tunnel_t *t, line_t *l, const uint8_t *data, size_t length);
bool rdpserverArmStage(tunnel_t *t, line_t *l, rdpserver_timer_kind_t kind, uint32_t ms);
void rdpserverCancelStage(tunnel_t *t, line_t *l, rdpserver_timer_kind_t kind);
void rdpserverPump(tunnel_t *t, line_t *l);
void rdpserverCancelSetup(tunnel_t *t, line_t *l);
line_t *rdpserverDetachBackend(tunnel_t *t, rdpserver_lstate_t *fls);
void rdpserverFinishDetachedBackend(tunnel_t *t, line_t *backend, bool send_finish);
void rdpserverGracefulFrontClose(tunnel_t *t, line_t *l);
int  rdpserverClassifyStep(tunnel_t *t, line_t *l);
bool rdpserverChildStillMine(tunnel_t *t, line_t *l);
void rdpserverChildFinish(tunnel_t *t, line_t *child);
void rdpserverChildPayload(tunnel_t *t, line_t *child, sbuf_t *buf);
void rdpserverFrontPause(tunnel_t *t, line_t *l, bool paused);
void rdpserverWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void rdpserverWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void rdpserverCloseFatal(tunnel_t *t, line_t *l);
void rdpserverIngest(tunnel_t *t, line_t *l, sbuf_t *buf);
void rdpserverFinishClean(tunnel_t *t, line_t *l);
bool rdpserverSendPrivateData(tunnel_t *t, line_t *l, sbuf_t *buf);
