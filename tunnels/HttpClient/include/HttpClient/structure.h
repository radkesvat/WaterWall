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
#include "close_drain.h"
#include "tunnel_startup.h"
#include "wwapi.h"

#include "internal_types/list.h"
#include "nghttp2/nghttp2.h"

/* Resolved once. Only stay-alive HTTP/2 needs an independent carrier. */
typedef enum httpclient_start_mode_e
{
    kHttpClientStartHttp1,
    kHttpClientStartHttp2,
    kHttpClientStartH2c,
    kHttpClientStartRawUpgrade
} httpclient_start_mode_t;

typedef enum httpclient_runtime_proto_e
{
    kHttpClientRuntimeUnknown      = 0,
    kHttpClientRuntimeHttp1        = 1,
    kHttpClientRuntimeHttp2        = 2,
    kHttpClientRuntimeWaitUpgrade  = 3,
    kHttpClientRuntimeAfterUpgrade = 4,
    kHttpClientRuntimeUpgradedRaw  = 5
} httpclient_runtime_proto_t;

typedef enum httpclient_h1_body_mode_e
{
    kHttpClientH1BodyNone       = 0,
    kHttpClientH1BodyChunked    = 1,
    kHttpClientH1BodyContentLen = 2,
    kHttpClientH1BodyUntilClose = 3
} httpclient_h1_body_mode_t;

typedef enum httpclient_split_role_e
{
    kHttpClientSplitRoleNone     = 0,
    kHttpClientSplitRoleMain     = 1,
    kHttpClientSplitRoleUpload   = 2,
    kHttpClientSplitRoleDownload = 3
} httpclient_split_role_t;

typedef enum httpclient_line_role_e
{
    kHttpClientLineDirect = 0,
    kHttpClientLineApplication,
    kHttpClientLineCarrier
} httpclient_line_role_t;

struct httpclient_lstate_s;

typedef struct httpclient_worker_state_s
{
    struct httpclient_lstate_s *owned_lines;
    struct list_head            split_closes;
    wloop_deferred_t            split_close_deferred;
    bool                        split_stopping;
} httpclient_worker_state_t;

typedef struct httpclient_tstate_s
{
    httpclient_worker_state_t *workers;
    h2_limits_t                h2_limits;
    wid_t                      worker_count;
    nghttp2_session_callbacks *cbs;
    h2_headers_t               h2_headers;
    nghttp2_option            *ngoptions;

    char *scheme;
    char *path;
    char  authority[512];
    char *method;
    char *user_agent;
    char *websocket_origin;
    char *websocket_subprotocol;
    char *websocket_extensions;
    char *upgrade_protocol;
    char *split_upload_method;
    char *split_download_method;
    char *split_upload_path;
    char *split_download_path;
    char *split_id_name;
    char *split_direction_name;
    char *split_upload_value;
    char *split_download_value;
    char *split_cache_bypass_name;
    char *split_token;
    char *split_token_name;

    const cJSON *headers;
    const cJSON *upgrade_request_headers;
    const cJSON *upgrade_response_headers;
    const cJSON *split_upload_headers;
    const cJSON *split_download_headers;

    enum http_method       method_enum;
    enum http_method       split_upload_method_enum;
    enum http_method       split_download_method_enum;
    enum http_content_type content_type;

    uint8_t *upgrade_settings_payload;
    size_t   upgrade_settings_payload_len;
    char    *upgrade_settings_b64;

    httpclient_start_mode_t  start_mode;
    http_version_mode_t      version_mode;
    http_h1_transport_mode_t h1_transport_mode;
    http_split_placement_t   split_id_placement;
    http_split_placement_t   split_direction_placement;
    http_split_placement_t   split_token_placement;
    bool                     enable_upgrade;
    bool                     stay_alive;
    bool                     websocket_enabled;
    bool                     split_cache_bypass;
    bool                     verbose;
} httpclient_tstate_t;

typedef struct httpclient_lstate_s
{
    tunnel_t *tunnel;
    line_t   *line;

    httpclient_line_role_t      line_role;
    line_t                     *application_line;
    line_t                     *carrier_line;
    struct httpclient_lstate_s *inventory_prev, *inventory_next;
    close_drain_t               detached_upload;

    nghttp2_session *session;

    http_receive_t  receive;
    buffer_stream_t in_stream;
    buffer_queue_t  pending_up;
    buffer_budget_t pending_up_budget;
    context_queue_t events_down;
    h2_data_queue_t h2_data;
    h2_output_t     h2_output;
    tunnel_startup_t startup; // HTTP/1 WebSocket or raw Upgrade

    httpclient_runtime_proto_t runtime_proto;

    int32_t h2_stream_id;

    http_chunk_decoder_t     chunk_decoder;
    http_websocket_decoder_t websocket_decoder;
    int64_t                  h1_body_remaining;

    httpclient_h1_body_mode_t h1_body_mode;

    int  websocket_h2_status_code;
    char websocket_key[32];
    size_t websocket_h2_protocol_length;

    httpclient_split_role_t split_role;
    line_t                 *split_main_line;
    line_t                 *split_upload_line;
    line_t                 *split_download_line;
    struct list_node        split_close_node;
    tunnel_feedback_wait_t           split_output;
    struct httpclient_split_start_s *split_start;
    sbuf_t                          *upload_body;
    char                    split_id[48];

    bool split_retiring : 1;
    bool split_send_final_chunk : 1;
    bool split_upload_started : 1;
    bool split_source_held : 1;
    bool h2_end_stream_emitted : 1;
    bool h2_stream_failed : 1;
    bool h2_completed_response_reset : 1;
    bool h2_error_goaway : 1;
    bool next_paused : 1;
    bool h1_headers_parsed : 1;
    bool h1_trailing_bytes_logged : 1;
    bool h2_headers_received : 1;
    bool response_complete : 1;
    bool prev_finished : 1;
    bool next_finished : 1;
    bool fin_sent : 1;
    bool websocket_active : 1;
    bool websocket_close_sent : 1;
    bool websocket_close_received : 1;
    bool websocket_h2_request_submitted : 1;
    bool websocket_h2_status_seen : 1;
    bool websocket_h2_protocol_seen : 1;
    bool websocket_h2_protocol_matches : 1;
    bool websocket_h2_extensions_seen : 1;
    bool h2_request_headers_sent : 1;
    bool pending_up_draining : 1;
} httpclient_lstate_t;

enum
{

    kHttpClientRequiredPaddingLeft = 16,

    kHttpClientPendingMaxBytes  = 2 * 1024 * 1024,
    kHttpClientPendingMaxCharge = 8 * 1024 * 1024,

    kHttpClientHttp1NestedMaxCharge  = 2 * 1024 * 1024,
    kHttpClientHttp2DataBytes        = 16 * 1024 - 9,
    kHttpClientHttp2SettingsMaxCount = 5,
    kHttpClientHttp2StreamWindow     = 6 * 1024 * 1024,
    kHttpClientHttp2ConnectionWindow = 15 * 1024 * 1024,
    kHttpClientDefaultHttp1Port      = 80,
    kHttpClientDefaultHttpsPort      = 443,

    kHttpClientSplitIdHexChars = 32,
    kHttpClientSplitIdCapacity = 33
};

bool httpclientParseSettings(httpclient_tstate_t *ts, const cJSON *settings);

WW_EXPORT void         httpclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *httpclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t httpclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void httpclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void httpclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void httpclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void httpclientTunnelUpstreamPause(tunnel_t *t, line_t *l);
void httpclientTunnelUpstreamResume(tunnel_t *t, line_t *l);

void httpclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void httpclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void httpclientUpdateRead(httpclient_lstate_t *ls);
void httpclientReadPressure(tunnel_t *t, line_t *l, bool paused);
void httpclientResumeHttp2(void *userdata);
void httpclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void httpclientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void httpclientTunnelDownstreamResume(tunnel_t *t, line_t *l);

void httpclientLinestateInitialize(httpclient_lstate_t *ls, tunnel_t *t, line_t *l);
void               httpclientCleanupLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
void httpclientLinestateDestroy(httpclient_lstate_t *ls);
static inline bool httpclientUsesHttp2(const httpclient_tstate_t *ts)
{
    return ts->start_mode == kHttpClientStartHttp2 || ts->start_mode == kHttpClientStartH2c;
}
bool httpclientUsesOwnedCarrier(const httpclient_tstate_t *ts);
bool httpclientRefreshSource(httpclient_lstate_t *ls);
void httpclientCarrierStart(tunnel_t *t, line_t *application);
void httpclientStartTransport(tunnel_t *t, line_t *l);
void httpclientCarrierClose(tunnel_t *t, line_t *carrier);
void httpclientCarrierFinish(tunnel_t *t, line_t *carrier);
void httpclientCloseDetachedApplication(tunnel_t *t, line_t *application);
void httpclientApplicationFinish(tunnel_t *t, line_t *application);
void httpclientOwnedLineRegister(httpclient_lstate_t *ls);
void httpclientOwnedLineUnlink(httpclient_lstate_t *ls);
void httpclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
bool httpclientCloseDrainAllowed(httpclient_lstate_t *ls);
void httpclientPeerClose(httpclient_lstate_t *ls);
void httpclientFinishInput(httpclient_lstate_t *ls);
void httpclientProgressClose(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
/* Consumes buf on every result; false asks the caller to close its exact line/association. */
bool httpclientQueuePendingUp(line_t *l, httpclient_lstate_t *ls, sbuf_t *buf);

size_t httpclientBuildHttp2Settings(const httpclient_tstate_t *ts,
                                    nghttp2_settings_entry     settings[kHttpClientHttp2SettingsMaxCount]);

bool httpclientTransportSendHttp1RequestHeaders(tunnel_t *t, line_t *l);
http1_header_t httpclientBuildHttp1RequestHeaders(tunnel_t *t, line_t *l);
bool httpclientTransportSendHttp1FinalChunk(tunnel_t *t, line_t *l);
bool httpclientTransportSendHttp1ChunkedPayload(tunnel_t *t, line_t *l, sbuf_t *payload);
void           httpclientSplitPressure(tunnel_t *t, httpclient_lstate_t *ls, bool paused);
bool httpclientTransportSendWebSocketData(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *payload);
bool httpclientTransportSendWebSocketClose(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
bool httpclientTransportDrainWebSocketDown(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);

/* Compare the complete case-sensitive token while its header storage is borrowed. */
static inline bool httpclientWebSocketProtocolMatches(const char *expected, const void *value, size_t length)
{
    return expected != NULL && strlen(expected) == length && memoryCompare(expected, value, length) == 0;
}

bool httpclientBuildHttp2Headers(httpclient_tstate_t *ts);
void httpclientTransportInitializeHttp2Callbacks(nghttp2_session_callbacks *callbacks);
bool httpclientTransportEnsureHttp2Session(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
bool httpclientTransportHandleUpgradeAccepted(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
bool httpclientTransportSendHttp2DataFrame(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *payload,
                                           bool end_stream);

/* Drained covers the carrier's startup queue only. DATA can still be waiting for credit. */
typedef enum httpclient_upload_result_e
{
    kHttpClientUploadWaiting,
    kHttpClientUploadDrained,
    kHttpClientUploadFailed
} httpclient_upload_result_t;

WW_MUST_USE httpclient_upload_result_t httpclientTransportFlushPendingUp(tunnel_t *t, line_t *l,
                                                                         httpclient_lstate_t *ls);

bool httpclientTransportFeedHttp2Input(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *buf);
bool httpclientTransportHandleHttp1ResponseHeaderPhase(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
bool httpclientTransportDrainHttp1ChunkedBody(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
bool httpclientTransportDrainHttp1Body(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
void httpclientTransportCloseBothDirections(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);

bool httpclientSplitIsEnabled(tunnel_t *t);
bool httpclientSplitGenerateId(char *out, size_t out_capacity);
void httpclientSplitUpstreamInit(tunnel_t *t, line_t *l);
void httpclientSplitUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void httpclientSplitUpstreamFinish(tunnel_t *t, line_t *l);
void httpclientSplitCancelStartup(httpclient_lstate_t *ls);
void httpclientSplitDownstreamFinish(tunnel_t *t, line_t *l);

/* Internal receive dispatch; public split input uses the serialized Payload entry. */
bool httpclientSplitProcessDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);

void httpclientSplitRejectInput(tunnel_t *t, line_t *l);
void httpclientSplitAbort(tunnel_t *t, line_t *line);

/* Render field lengths only: request paths and peer header values may contain
 * credentials or control bytes that must not enter diagnostic records. */
static inline size_t httpclientLogTextBytes(const char *text)
{
    return text != NULL ? stringLength(text) : 0;
}
