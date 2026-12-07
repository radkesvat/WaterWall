#pragma once

#include "HttpCommon/chunk_decoder.h"
#include "HttpCommon/h2_data.h"
#include "HttpCommon/receive.h"
#include "HttpCommon/websocket_decoder.h"
#include "wwapi.h"

#include "http2_def.h"
#include "http_def.h"
#include "internal_types/list.h"
#include "nghttp2/nghttp2.h"

typedef enum httpclient_version_mode_e
{
    kHttpClientVersionModeHttp1 = 1,
    kHttpClientVersionModeHttp2 = 2,
    kHttpClientVersionModeBoth  = 3
} httpclient_version_mode_t;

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

typedef enum httpclient_h1_transport_mode_e
{
    kHttpClientH1TransportSingle = 0,
    kHttpClientH1TransportSplit  = 1
} httpclient_h1_transport_mode_t;

typedef enum httpclient_split_role_e
{
    kHttpClientSplitRoleNone     = 0,
    kHttpClientSplitRoleMain     = 1,
    kHttpClientSplitRoleUpload   = 2,
    kHttpClientSplitRoleDownload = 3
} httpclient_split_role_t;

typedef enum httpclient_split_placement_e
{
    kHttpClientSplitPlacementQuery  = 0,
    kHttpClientSplitPlacementHeader = 1,
    kHttpClientSplitPlacementCookie = 2,
    kHttpClientSplitPlacementPath   = 3
} httpclient_split_placement_t;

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
    wtimer_t                   *split_close_timer;
} httpclient_worker_state_t;

typedef struct httpclient_tstate_s
{
    httpclient_worker_state_t   *workers;
    uint32_t                     close_drain_timeout_ms;
    wid_t                        worker_count;
    atomic_bool                  stopping;
    nghttp2_session_callbacks *cbs;
    nghttp2_option            *ngoptions;

    char *scheme;
    char *path;
    char *host;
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

    int host_port;

    uint8_t *upgrade_settings_payload;
    size_t   upgrade_settings_payload_len;
    char    *upgrade_settings_b64;

    httpclient_version_mode_t      version_mode;
    httpclient_h1_transport_mode_t h1_transport_mode;
    httpclient_split_placement_t   split_id_placement;
    httpclient_split_placement_t   split_direction_placement;
    httpclient_split_placement_t   split_token_placement;
    bool                           enable_upgrade;
    bool                           stay_alive;
    bool                           websocket_enabled;
    bool                           split_cache_bypass;
    bool                           verbose;
} httpclient_tstate_t;

typedef struct httpclient_lstate_s
{
    tunnel_t *tunnel;
    line_t   *line;

    httpclient_line_role_t      line_role;
    line_t                     *application_line;
    line_t                     *carrier_line;
    struct httpclient_lstate_s *inventory_prev, *inventory_next;
    wtimer_t                   *close_drain_timer;
    uint64_t                    close_drain_deadline_ms;

    nghttp2_session *session;

    buffer_stream_t            in_stream;
    buffer_queue_t             pending_up;
    buffer_budget_t            pending_up_budget;
    context_queue_t            events_down;
    h2_data_queue_t            h2_data;

    httpclient_runtime_proto_t runtime_proto;

    int32_t h2_stream_id;

    http_chunk_decoder_t     chunk_decoder;
    http_websocket_decoder_t websocket_decoder;
    http_receive_t           receive;
    int64_t h1_body_remaining;

    httpclient_h1_body_mode_t h1_body_mode;

    int  websocket_h2_status_code;
    char websocket_key[32];
    char websocket_h2_protocol[128];
    char websocket_h2_extensions[256];

    httpclient_split_role_t split_role;
    line_t                 *split_main_line;
    line_t                 *split_upload_line;
    line_t                 *split_download_line;
    struct list_node        split_close_node;
    char                    split_id[48];

    bool split_retiring : 1;
    bool split_send_final_chunk : 1;
    bool split_upload_started : 1;
    bool startup_in_progress : 1;
    bool h2_sending : 1;
    bool close_driving : 1;
    bool h2_end_stream_emitted : 1;
    bool h2_stream_failed : 1;
    bool h2_error_goaway : 1;
    bool h2_source_paused : 1;
    bool next_paused : 1;
    bool application_read_paused : 1;
    bool h1_headers_parsed : 1;
    bool h1_trailing_bytes_logged : 1;
    bool h2_headers_received : 1;
    bool response_complete : 1;
    bool prev_finished : 1;
    bool next_finished : 1;
    bool fin_sent : 1;
    bool websocket_active : 1;
    bool websocket_waiting_handshake : 1;
    bool websocket_close_sent : 1;
    bool websocket_close_received : 1;
    bool websocket_h2_waiting_connect : 1;
    bool websocket_h2_request_submitted : 1;
    bool websocket_h2_status_seen : 1;
    bool websocket_h2_protocol_seen : 1;
    bool websocket_h2_extensions_seen : 1;
    bool h1_write_in_progress : 1;
    bool h2_request_headers_sent : 1;
    bool pending_up_draining : 1;
} httpclient_lstate_t;

enum
{
    kTunnelStateSize = sizeof(httpclient_tstate_t),
    kLineStateSize   = sizeof(httpclient_lstate_t),

    kHttpClientRequiredPaddingLeft = 16,

    kHttpClientBufferQueueCap   = 8,
    kHttpClientPendingMaxBytes       = 2 * 1024 * 1024,
    kHttpClientPendingMaxCharge      = 8 * 1024 * 1024,
    kHttpClientDefaultCloseDrainTimeoutMs = 30000,
    kHttpClientMaxCloseDrainTimeoutMs     = 86400000,
    kHttpClientHttp2PauseDataBytes        = 1024 * 1024,
    kHttpClientHttp2ResumeDataBytes       = 256 * 1024,
    kHttpClientHttp2MaxDataBytes          = 16 * 1024 * 1024,
    kHttpClientHttp2MaxDataCharge         = 16 * 1024 * 1024,
    kHttpClientMaxHeaderBytes   = 64 * 1024,
    kHttpClientHttp1ChunkBodyBytes   = 16 * 1024 - 12,

    kHttpClientHttp1NestedMaxBytes   = 1024 * 1024,
    kHttpClientHttp1NestedMaxCharge  = 2 * 1024 * 1024,
    kHttpClientHttp2DataBytes        = 16 * 1024 - 9,
    kHttpClientHttp2SettingsMaxCount = 5,
    kHttpClientHttp2StreamWindow     = 6 * 1024 * 1024,
    kHttpClientHttp2ConnectionWindow = 15 * 1024 * 1024,
    kHttpClientDefaultHttp1Port = 80,
    kHttpClientDefaultHttpsPort = 443,

    kHttpClientSplitIdHexChars = 32,
    kHttpClientSplitIdCapacity = 33
};

WW_EXPORT void         httpclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *httpclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t httpclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void httpclientTunnelUpStreamInit(tunnel_t *t, line_t *l);
void httpclientTunnelUpStreamFinish(tunnel_t *t, line_t *l);
void httpclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void httpclientTunnelUpStreamPause(tunnel_t *t, line_t *l);
void httpclientTunnelUpStreamResume(tunnel_t *t, line_t *l);

void httpclientTunnelDownStreamEst(tunnel_t *t, line_t *l);
void httpclientTunnelDownStreamFinish(tunnel_t *t, line_t *l);
void httpclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void httpclientTunnelDownStreamPause(tunnel_t *t, line_t *l);
void httpclientTunnelDownStreamResume(tunnel_t *t, line_t *l);

void httpclientLinestateInitialize(httpclient_lstate_t *ls, tunnel_t *t, line_t *l);
void httpclientLinestateDestroy(httpclient_lstate_t *ls);
bool httpclientUsesOwnedCarrier(const httpclient_tstate_t *ts);
void httpclientCarrierStart(tunnel_t *t, line_t *application);
void httpclientStartTransport(tunnel_t *t, line_t *l);
void httpclientCarrierClose(tunnel_t *t, line_t *carrier);
void httpclientApplicationFinish(tunnel_t *t, line_t *application);
void httpclientOwnedLineRegister(httpclient_lstate_t *ls);
void httpclientOwnedLineUnlink(httpclient_lstate_t *ls);
void httpclientTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context);
void httpclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
bool httpclientCloseDrainAllowed(httpclient_lstate_t *ls);
void httpclientCancelCloseDrain(httpclient_lstate_t *ls);
void httpclientProgressClose(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
bool httpclientRefreshHttp2SourcePressure(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
/* Consumes buf on every result; false asks the caller to close its exact line/association. */
bool httpclientQueuePendingUp(line_t *l, httpclient_lstate_t *ls, sbuf_t *buf);

sbuf_t *allocBufferForLength(line_t *l, uint32_t len);
size_t  httpclientBuildHttp2Settings(const httpclient_tstate_t *ts,
                                     nghttp2_settings_entry     settings[kHttpClientHttp2SettingsMaxCount]);

bool httpclientTransportSendHttp1RequestHeaders(tunnel_t *t, line_t *l, bool upgrade_to_h2);
bool httpclientTransportSendHttp1SplitRequestHeaders(tunnel_t *t, line_t *l);
bool httpclientTransportSendHttp1FinalChunk(tunnel_t *t, line_t *l);
bool httpclientTransportSendHttp1ChunkedPayload(tunnel_t *t, line_t *l, sbuf_t *payload);
bool httpclientTransportSendWebSocketData(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *payload,
                                          uint8_t opcode);
bool httpclientTransportSendWebSocketClose(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
bool httpclientTransportDrainWebSocketDown(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);

bool httpclientTransportEnsureHttp2Session(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
bool httpclientTransportHandleUpgradeAccepted(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
bool httpclientTransportSendHttp2DataFrame(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *payload,
                                           bool end_stream);

bool httpclientTransportFlushPendingUp(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
bool httpclientTransportFinishCustomUpgrade(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
bool httpclientTransportQueueRawInput(tunnel_t *t, line_t *l, sbuf_t *buf, bool upstream);
bool httpclientTransportFeedHttp2Input(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *buf);
bool httpclientTransportHandleHttp1ResponseHeaderPhase(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
bool httpclientTransportDrainHttp1ChunkedBody(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
bool httpclientTransportDrainHttp1Body(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
void httpclientTransportCloseBothDirections(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);
void httpclientTransportCloseNextDirection(tunnel_t *t, line_t *l, httpclient_lstate_t *ls);

bool httpclientSplitIsEnabled(tunnel_t *t);
bool httpclientSplitGenerateId(char *out, size_t out_capacity);
void httpclientSplitUpStreamInit(tunnel_t *t, line_t *l);
void httpclientSplitUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void httpclientSplitUpStreamFinish(tunnel_t *t, line_t *l);
void httpclientSplitDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void httpclientSplitDownStreamFinish(tunnel_t *t, line_t *l);

/* Internal receive dispatch; public split input uses the serialized Payload entry. */
void httpclientSplitProcessDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);

void httpclientSplitRejectInput(tunnel_t *t, line_t *l);
void httpclientSplitDrainCloses(httpclient_worker_state_t *ws, bool graceful);
void httpclientSplitStop(tunnel_t *t, line_t *line, bool graceful);

/* Render field lengths only: request paths and peer header values may contain
 * credentials or control bytes that must not enter diagnostic records. */
static inline size_t httpclientLogTextBytes(const char *text)
{
    return text != NULL ? stringLength(text) : 0;
}
