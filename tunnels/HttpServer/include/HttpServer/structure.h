#pragma once

#include "HttpCommon/buffers.h"
#include "HttpCommon/chunk_decoder.h"
#include "HttpCommon/h2_config.h"
#include "HttpCommon/h2_data.h"
#include "HttpCommon/http1.h"
#include "HttpCommon/http2_def.h"
#include "HttpCommon/http_def.h"
#include "HttpCommon/receive.h"
#include "HttpCommon/settings.h"
#include "HttpCommon/websocket_decoder.h"
#include "wwapi.h"

#include "internal_types/list.h"
#include "nghttp2/nghttp2.h"

#define i_type hmap_httpserver_split_t      // NOLINT
#define i_key  hash_t                       // NOLINT
#define i_val  struct httpserver_lstate_s * // NOLINT
#include "stc/hmap.h"

typedef enum httpserver_runtime_proto_e
{
    kHttpServerRuntimeUnknown     = 0,
    kHttpServerRuntimeHttp1       = 1,
    kHttpServerRuntimeHttp2       = 2,
    kHttpServerRuntimeUpgradedRaw = 3
} httpserver_runtime_proto_t;

typedef enum httpserver_h1_body_mode_e
{
    kHttpServerH1BodyNone       = 0,
    kHttpServerH1BodyChunked    = 1,
    kHttpServerH1BodyContentLen = 2
} httpserver_h1_body_mode_t;

/* A capable server selects its lifetime geometry before next Init. Protocol
 * storage stays on the borrowed wire; its owned service is only an association. */
typedef enum httpserver_line_role_e
{
    kHttpServerLineDirect,
    kHttpServerLineWire,
    kHttpServerLineService
} httpserver_line_role_t;

typedef enum httpserver_split_role_e
{
    kHttpServerSplitRoleNone     = 0,
    kHttpServerSplitRoleUnknown  = 1,
    kHttpServerSplitRoleUpload   = 2,
    kHttpServerSplitRoleDownload = 3,
    kHttpServerSplitRoleMain     = 4
} httpserver_split_role_t;

typedef enum httpserver_split_close_e
{
    kHttpServerSplitCloseNone,
    kHttpServerSplitCloseFinish,
    kHttpServerSplitCloseResponse
} httpserver_split_close_t;

typedef struct httpserver_split_worker_s
{
    struct list_head main_lines;
    struct list_head pending_close;
    wloop_deferred_t close_deferred;
    bool             stopping;
} httpserver_split_worker_t;

typedef struct httpserver_lstate_s
{
    tunnel_t *tunnel;
    line_t   *line;

    httpserver_line_role_t line_role;
    line_t                *service_line;
    line_t                *wire_line;

    nghttp2_session *session;
    wtimer_t        *close_drain_timer;
    uint64_t         close_drain_deadline_ms;

    buffer_stream_t in_stream;
    sbuf_t         *pending_down_active; // Ready input or its remaining suffix, ahead of the backlog.
    buffer_queue_t  pending_down;
    buffer_budget_t pending_down_budget;
    context_queue_t events_up;
    h2_data_queue_t h2_data;

    httpserver_runtime_proto_t runtime_proto;

    int32_t h2_stream_id;
    size_t  h2_path_length;

    http_chunk_decoder_t     chunk_decoder;
    http_websocket_decoder_t websocket_decoder;
    http_receive_t           receive;
    int64_t                  h1_body_remaining;

    httpserver_h1_body_mode_t h1_body_mode;

    char websocket_h2_method[16];
    char websocket_h2_protocol[32];
    char websocket_h2_authority[512];
    char websocket_h2_version[16];
    char websocket_h2_subprotocol[256];
    char websocket_h2_origin[512];

    httpserver_split_role_t  split_role;
    line_t                  *split_main_line;
    line_t                  *split_upload_line;
    line_t                  *split_download_line;
    buffer_queue_t           split_pending_up;
    hash_t                   split_hash;
    struct list_head         split_entry;
    httpserver_split_close_t split_close;

    bool h1_headers_parsed : 1;
    bool h1_request_finished : 1;
    bool h1_trailing_bytes_logged : 1;
    bool h1_response_headers_sent : 1;
    bool pending_down_draining : 1;
    bool h2_sending : 1;
    bool h2_response_headers_sent : 1;
    bool h2_request_finished : 1;
    bool h2_request_rejected : 1;
    bool h2_path_matches : 1;
    bool h2_stream_closed : 1;
    bool fin_sent : 1;
    bool h2_end_stream_emitted : 1;
    bool h2_source_paused : 1;    // our DATA backlog paused next
    bool prev_paused : 1;         // prev paused next through us
    bool service_read_paused : 1; // next paused carrier reads through us
    bool prev_finished : 1;
    bool next_finished : 1;
    bool finish_dispatching : 1; // synchronous final output owns cleanup until it returns
    bool websocket_active : 1;
    bool websocket_close_sent : 1;
    bool websocket_close_received : 1;
    bool websocket_h2_method_seen : 1;
    bool websocket_h2_protocol_seen : 1;
    bool websocket_h2_authority_seen : 1;
    bool websocket_h2_version_seen : 1;
    bool websocket_h2_subprotocol_seen : 1;
    bool websocket_h2_origin_seen : 1;
} httpserver_lstate_t;

typedef struct httpserver_tstate_s
{
    nghttp2_session_callbacks *cbs;
    h2_headers_t               h2_headers;
    char                       h2_status[4];
    nghttp2_option            *ngoptions;

    char *expected_host;
    char *expected_path;
    char *expected_method;
    char *websocket_origin;
    char *websocket_subprotocol;
    char *upgrade_protocol;
    char *split_upload_method;
    char *split_download_method;
    char *split_upload_path;
    char *split_download_path;
    char *split_id_name;
    char *split_direction_name;
    char *split_upload_value;
    char *split_download_value;
    char *split_token;
    char *split_token_name;

    const cJSON *headers;
    const cJSON *upgrade_request_headers;
    const cJSON *upgrade_response_headers;

    enum http_method       expected_method_enum;
    enum http_method       split_upload_method_enum;
    enum http_method       split_download_method_enum;
    enum http_content_type content_type;
    int                    status_code;
    uint32_t               close_drain_timeout_ms;
    h2_limits_t            h2_limits;

    wmutex_t                   split_upload_map_mutex;
    wmutex_t                   split_download_map_mutex;
    hmap_httpserver_split_t    split_upload_map;
    hmap_httpserver_split_t    split_download_map;
    httpserver_split_worker_t *split_workers;
    wid_t                      split_worker_count;

    http_version_mode_t      version_mode;
    http_h1_transport_mode_t h1_transport_mode;
    http_split_placement_t   split_id_placement;
    http_split_placement_t   split_direction_placement;
    http_split_placement_t   split_token_placement;
    bool                     enable_upgrade;
    bool                     websocket_enabled;
    bool                     split_maps_initialized;
    bool                     no_split_upload_buffering_limit;
    bool                     verbose;
} httpserver_tstate_t;

enum
{

    kHttpServerRequiredPaddingLeft = 16,

    kHttpServerBufferQueueCap          = 8,
    kHttpServerPendingBytes            = 2 * 1024 * 1024,
    kHttpServerPendingCharge           = 8 * 1024 * 1024,
    kHttpServerHttp2StreamWindow       = 6 * 1024 * 1024,
    kHttpServerHttp2ConnectionWindow   = 6 * 1024 * 1024,
    kHttpServerHttp2FrameBytes         = 32 * 1024,
    kHttpServerHttp2PauseDataBytes     = 1024 * 1024,
    kHttpServerHttp2ResumeDataBytes    = 256 * 1024,
    kHttpServerUpgradeQueueChargeLimit = 2 * 1024 * 1024,
    kHttpServerSplitMaxBuffering       = 65535 * 2,
};

bool httpserverParseSettings(httpserver_tstate_t *ts, const cJSON *settings);

WW_EXPORT void         httpserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *httpserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t httpserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void httpserverTunnelUpStreamInit(tunnel_t *t, line_t *l);
void httpserverTunnelUpStreamEst(tunnel_t *t, line_t *l);
void httpserverTunnelUpStreamFinish(tunnel_t *t, line_t *l);
void httpserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void httpserverTunnelUpStreamPause(tunnel_t *t, line_t *l);
void httpserverTunnelUpStreamResume(tunnel_t *t, line_t *l);

void httpserverTunnelDownStreamEst(tunnel_t *t, line_t *l);
void httpserverTunnelDownStreamFinish(tunnel_t *t, line_t *l);
void httpserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void httpserverTunnelDownStreamPause(tunnel_t *t, line_t *l);
void httpserverTunnelDownStreamResume(tunnel_t *t, line_t *l);

void httpserverLinestateInitialize(httpserver_lstate_t *ls, tunnel_t *t, line_t *l);
void httpserverLinestateDestroy(httpserver_lstate_t *ls);

bool httpserverAuthorityMatchesExpectedHost(const char *expected, const char *actual);

bool httpserverTransportSendHttp1ResponseHeaders(tunnel_t *t, line_t *l);
bool httpserverTransportSendHttp1FinalChunk(tunnel_t *t, line_t *l);
bool httpserverTransportSendHttp1Chunk(tunnel_t *t, line_t *l, sbuf_t *payload);
bool httpserverTransportSendWebSocketData(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *payload);
bool httpserverTransportSendWebSocketClose(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool httpserverTransportDrainWebSocketUp(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);

/* Configure once during construction, before workers can create sessions from this shared table. */
bool httpserverBuildHttp2Headers(httpserver_tstate_t *ts);
void httpserverTransportInitializeHttp2Callbacks(nghttp2_session_callbacks *callbacks);
bool httpserverTransportPrepareHttp2Session(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool httpserverTransportEnsureHttp2Session(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool httpserverTransportSubmitHttp2ResponseHeaders(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, bool end_stream);
bool httpserverTransportSendHttp2DataFrame(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *payload,
                                           bool end_stream);

/* Takes ownership on both success and refusal; the caller closes on refusal. */
bool httpserverTransportQueuePendingDown(line_t *l, httpserver_lstate_t *ls, sbuf_t *payload);
bool httpserverTransportWriteResponse(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *payload);
bool httpserverTransportDrainResponseBody(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool httpserverTransportFlushPendingDown(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
void httpserverTransportQueueUpgradePayload(tunnel_t *t, line_t *l, sbuf_t *buf, bool upstream);
bool httpserverTransportFeedHttp2Input(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *buf);
bool httpserverTransportDetectRuntimeProtocol(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool httpserverTransportHandleHttp1RequestHeaderPhase(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool httpserverTransportDrainHttp1ChunkedRequestBody(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool httpserverTransportDrainHttp1RequestBody(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
void httpserverTransportCloseBothDirections(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
void httpserverTransportCloseNextDirection(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
void httpserverTransportClosePrevDirection(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);

/* A "both" wire can still switch to h2c while its first header is incomplete. */
static inline bool httpserverRequestReady(const httpserver_lstate_t *ls)
{
    return ls->runtime_proto == kHttpServerRuntimeHttp2 ? ls->h2_stream_id > 0 : ls->h1_headers_parsed;
}

static inline bool httpserverWireWaitingForRequest(const httpserver_lstate_t *ls)
{
    return ls->line_role == kHttpServerLineWire && ! httpserverRequestReady(ls) &&
           bufferbudgetGetUsage(&ls->pending_down_budget).bytes != 0;
}

/* Owner-worker completion deadline for an independent wire. */
void httpserverStartCloseDrain(httpserver_lstate_t *ls);
bool httpserverCloseDrainAllowed(httpserver_lstate_t *ls);
bool httpserverArmCloseDrain(httpserver_lstate_t *ls);
void httpserverCancelCloseDrain(httpserver_lstate_t *ls);

void httpserverCopyObservedIpDomain(address_context_t *dest, const address_context_t *source);

/* Independent HTTP/2-capable wire/service lifetimes. */
bool httpserverServiceStart(tunnel_t *t, line_t *wire);
void httpserverServiceFinish(tunnel_t *t, line_t *service);
void httpserverServiceClose(tunnel_t *t, line_t *service, bool notify_next);
void httpserverWireDetachService(tunnel_t *t, httpserver_lstate_t *ls);
void httpserverWireClose(tunnel_t *t, line_t *wire, bool notify_prev);
void httpserverFinishResponse(tunnel_t *t, line_t *wire);
void httpserverResumeInput(tunnel_t *t, line_t *wire);
void httpserverQueueClose(tunnel_t *t, line_t *line, httpserver_split_close_t how);

/* The caller retains its wire across callbacks and rechecks its exact slot. */
line_t *httpserverUpstreamTargetLine(httpserver_lstate_t *ls, line_t *fallback);

bool httpserverSplitIsEnabled(tunnel_t *t);
void httpserverSplitInitWorkers(httpserver_tstate_t *ts);
void httpserverSplitDestroyWorkers(httpserver_tstate_t *ts);
void httpserverSplitWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void httpserverSplitUpStreamInit(tunnel_t *t, line_t *l);
void httpserverSplitUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void httpserverSplitUpStreamFinish(tunnel_t *t, line_t *l);
void httpserverSplitDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void httpserverSplitDownStreamFinish(tunnel_t *t, line_t *l);
void httpserverSplitFinishRequest(tunnel_t *t, line_t *main);

static inline uint64_t httpserverSplitWaitingLimit(line_t *line)
{
    const uint64_t basis = bufferpoolGetWaitingBudgetBasis(lineGetBufferPool(line));
    return (uint64_t) kHttpServerSplitMaxBuffering * max(UINT64_C(1), (basis + 32767) / 32768);
}

/* Internal receive dispatch; public split input uses the serialized Payload entry. */
void httpserverSplitProcessUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
bool httpserverTransportFinishCustomUpgrade(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);

void httpserverSplitRejectInput(tunnel_t *t, line_t *l);

bool httpserverDrainSplitInput(tunnel_t *t, line_t *l);

/* Render field lengths only: request paths and peer header values may contain
 * credentials or control bytes that must not enter diagnostic records. */
static inline size_t httpserverLogTextBytes(const char *text)
{
    return text != NULL ? stringLength(text) : 0;
}
