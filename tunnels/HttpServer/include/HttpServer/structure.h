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
#include "tunnel_progress.h"

/* Look up a borrowed span. Only insertion of a new waiting half copies
 * the ID. Map growth moves the descriptor and keeps its bytes stable. */
static inline http1_span_t httpserverCopySplitId(http1_span_t id)
{
    assert(id.length && id.length <= kHttp1MaxHeaderBytes);
    char *copy = memoryAllocate(id.length);
    memoryCopy(copy, id.data, id.length);
    return (http1_span_t) {.data = copy, .length = id.length};
}

static inline void httpserverDropSplitId(http1_span_t *id)
{
    memoryFree((void *) id->data);
}

static inline size_t httpserverSplitIdHash(const http1_span_t *id)
{
    return (size_t) calcHashBytes(id->data, id->length);
}

static inline bool httpserverSplitIdEqual(const http1_span_t *a, const http1_span_t *b)
{
    return a->length == b->length && memoryCompare(a->data, b->data, a->length) == 0;
}

#define i_type     hmap_httpserver_split_t      // NOLINT
#define i_key      http1_span_t                 // NOLINT
#define i_val      struct httpserver_lstate_s * // NOLINT
#define i_hash     httpserverSplitIdHash        // NOLINT
#define i_eq       httpserverSplitIdEqual       // NOLINT
#define i_keyfrom  httpserverCopySplitId        // NOLINT
#define i_keydrop  httpserverDropSplitId        // NOLINT
#define i_no_clone                              // NOLINT
#include "stc/hmap.h"
#undef i_no_clone
#undef i_keydrop
#undef i_keyfrom
#undef i_eq
#undef i_hash
#undef i_val
#undef i_key
#undef i_type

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

typedef enum httpserver_split_role_e
{
    kHttpServerSplitRoleNone     = 0,
    kHttpServerSplitRoleUnknown  = 1,
    kHttpServerSplitRoleUpload   = 2,
    kHttpServerSplitRoleDownload = 3,
    kHttpServerSplitRoleMain     = 4,
    kHttpServerSplitRoleMoved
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
    struct list_head transports;
    struct list_head pending_close;
    wloop_deferred_t close_deferred;
    bool             stopping;
} httpserver_split_worker_t;

typedef struct httpserver_lstate_s
{
    tunnel_t *tunnel;
    line_t   *line;

    nghttp2_session *session;

    sbuf_t                *response_body;
    buffer_queue_t         pending_down;
    buffer_budget_t        pending_down_budget;
    h2_data_queue_t        h2_data;
    h2_output_t            h2_output;

    httpserver_runtime_proto_t runtime_proto;

    int32_t h2_stream_id;
    size_t  h2_path_length;
    size_t  websocket_h2_subprotocol_length;

    http_chunk_decoder_t     chunk_decoder;
    http_websocket_decoder_t websocket_decoder;
    http_receive_t           receive;
    int64_t                  h1_body_remaining;

    httpserver_h1_body_mode_t h1_body_mode;

    char websocket_h2_method[16];
    char websocket_h2_protocol[32];
    char websocket_h2_authority[512];
    char websocket_h2_version[16];
    char websocket_h2_origin[512];

    httpserver_split_role_t  split_role;
    line_t                  *split_main_line;
    line_t                  *split_upload_line;
    line_t                  *split_download_line;
    http1_span_t             split_waiting_id; // Borrows the map key until removal.
    struct list_head         split_entry;
    struct list_head         transport_entry;
    httpserver_split_close_t split_close;

    bool h1_headers_parsed : 1;
    bool h1_request_finished : 1;
    bool h1_trailing_bytes_logged : 1;
    bool h1_response_headers_sent : 1;
    bool h2_response_headers_sent : 1;
    bool h2_request_finished : 1;
    bool h2_request_rejected : 1;
    bool h2_path_matches : 1;
    bool h2_stream_closed : 1;
    bool h2_stream_reset : 1;
    bool h2_end_stream_emitted : 1;
    bool prev_finished : 1;
    bool next_finished : 1;
    bool service_started : 1; // the accepted opening has submitted service Init
    bool websocket_active : 1;
    bool websocket_close_sent : 1;
    bool websocket_close_received : 1;
    bool websocket_h2_method_seen : 1;
    bool websocket_h2_protocol_seen : 1;
    bool websocket_h2_authority_seen : 1;
    bool websocket_h2_version_seen : 1;
    bool websocket_h2_subprotocol_matches : 1;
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

    kHttpServerPendingBytes            = 2 * 1024 * 1024,
    kHttpServerPendingCharge           = 8 * 1024 * 1024,
    kHttpServerHttp2StreamWindow       = 6 * 1024 * 1024,
    kHttpServerHttp2ConnectionWindow   = 6 * 1024 * 1024,
    kHttpServerHttp2FrameBytes         = 32 * 1024,
    kHttpServerSplitMaxBuffering       = 65535 * 2,
};

bool httpserverParseSettings(httpserver_tstate_t *ts, const cJSON *settings);

WW_EXPORT void         httpserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *httpserverTunnelCreate(node_t *node);

void httpserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void httpserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t httpserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void httpserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
void httpserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
input_result_t httpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void httpserverLinestateInitialize(httpserver_lstate_t *ls, tunnel_t *t, line_t *l);
void httpserverCleanupLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
void httpserverLinestateDestroy(httpserver_lstate_t *ls);

bool httpserverAuthorityMatchesExpectedHost(const char *expected, const char *actual);
bool httpserverOffersWebSocketSubprotocol(const char *value, const char *expected);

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
bool httpserverTransportWriteResponse(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *payload);
bool httpserverAwaitResponseWire(httpserver_lstate_t *ls);
bool httpserverWatchDownload(httpserver_lstate_t *ls);
bool httpserverTransportFlushPendingDown(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool httpserverTransportFeedHttp2Input(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, stream_input_t *wire);
bool httpserverTransportDetectRuntimeProtocol(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool httpserverTransportHandleHttp1RequestHeaderPhase(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool httpserverTransportDrainHttp1ChunkedRequestBody(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool httpserverTransportDrainHttp1RequestBody(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
void httpserverTransportCloseBothDirections(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool httpserverServiceStart(tunnel_t *t, line_t *line);
bool httpserverRefreshSource(httpserver_lstate_t *ls);
void httpserverFinishInput(httpserver_lstate_t *ls);
void httpserverProgressClose(httpserver_lstate_t *ls);
void httpserverLinkReader(httpserver_lstate_t *wire, line_t *target);
void httpserverUpdateRead(httpserver_lstate_t *ls);
void httpserverResumeHttp2(httpserver_lstate_t *ls);
void httpserverProgress(tunnel_t *t, line_t *l);
void httpserverResumeReceive(httpserver_lstate_t *ls);
void httpserverWireReady(tunnel_t *t, line_t *l);

/* The caller retains its wire across callbacks and rechecks its exact slot. */
line_t *httpserverUpstreamTargetLine(httpserver_lstate_t *ls, line_t *fallback);

bool httpserverSplitIsEnabled(tunnel_t *t);
void httpserverSplitInitWorkers(httpserver_tstate_t *ts);
void httpserverSplitDestroyWorkers(httpserver_tstate_t *ts);
void httpserverSplitWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void httpserverSplitUpstreamInit(tunnel_t *t, line_t *l);
void httpserverSplitUpstreamFinish(tunnel_t *t, line_t *l);
void httpserverSplitDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void httpserverSplitDownstreamFinish(tunnel_t *t, line_t *l);
void httpserverSplitFinishRequest(tunnel_t *t, line_t *main);

static inline uint64_t httpserverSplitWaitingLimit(line_t *line)
{
    const uint64_t basis = bufferpoolGetWaitingBudgetBasis(lineGetBufferPool(line));
    return (uint64_t) kHttpServerSplitMaxBuffering * max(UINT64_C(1), (basis + 32767) / 32768);
}

/* Internal receive dispatch; public split input uses the serialized Payload entry. */
bool httpserverSplitProcessUpstreamPayload(tunnel_t *t, line_t *l, stream_input_t *wire);

void httpserverSplitRejectInput(tunnel_t *t, line_t *l);
void httpserverSplitAbort(tunnel_t *t, line_t *l);

bool httpserverSplitStartService(httpserver_lstate_t *upload);

/* Render field lengths only: request paths and peer header values may contain
 * credentials or control bytes that must not enter diagnostic records. */
static inline size_t httpserverLogTextBytes(const char *text)
{
    return text != NULL ? stringLength(text) : 0;
}
