#include "structure.h"

#include "loggers/network_logger.h"

void httpclientLinestateInitialize(httpclient_lstate_t *ls, tunnel_t *t, line_t *l)
{
    *ls = (httpclient_lstate_t) {.tunnel                         = t,
                                 .line                           = l,
                                 .session                        = NULL,
                                 .in_stream                      = bufferstreamCreate(lineGetBufferPool(l), 0),
                                 .pending_up                     = bufferqueueCreate(kHttpClientBufferQueueCap),
                                 .events_down                    = contextqueueCreate(),
                                 .runtime_proto                  = kHttpClientRuntimeUnknown,
                                 .h2_stream_id                   = 0,
                                 .h1_body_remaining              = 0,
                                 .h1_headers_parsed              = false,
                                 .h1_trailing_bytes_logged       = false,
                                 .h1_body_mode                   = kHttpClientH1BodyNone,
                                 .h2_headers_received            = false,
                                 .response_complete              = false,
                                 .prev_finished                  = false,
                                 .next_finished                  = false,
                                 .fin_sent                       = false,
                                 .websocket_active               = false,
                                 .websocket_waiting_handshake    = false,
                                 .websocket_close_sent           = false,
                                 .websocket_close_received       = false,
                                 .websocket_h2_waiting_connect   = false,
                                 .websocket_h2_request_submitted = false,
                                 .websocket_h2_status_seen       = false,
                                 .websocket_h2_protocol_seen     = false,
                                 .websocket_h2_extensions_seen   = false,
                                 .websocket_h2_status_code       = 0,
                                 .split_role                     = kHttpClientSplitRoleNone,
                                 .split_main_line                = NULL,
                                 .split_upload_line              = NULL,
                                 .split_download_line            = NULL,
                                 .h1_write_in_progress           = false,
                                 .h2_request_headers_sent        = false};
    bufferbudgetInit(&ls->pending_up_budget,
                     (buffer_budget_cost_t) {kHttpClientPendingMaxBytes, kHttpClientPendingMaxCharge});
    bufferqueueAttachBudget(&ls->pending_up, &ls->pending_up_budget);
    httpReceiveInit(&ls->receive);
    h2DataInit(&ls->h2_data, lineGetBufferPool(l), kHttpClientHttp2DataBytes);
    list_init(&ls->split_close_node);
}

void httpclientLinestateDestroy(httpclient_lstate_t *ls)
{
    httpclientCancelCloseDrain(ls);
    httpclientOwnedLineUnlink(ls);
    list_del_init(&ls->split_close_node);
    if (ls->session != NULL)
    {
        nghttp2_session_del(ls->session);
        ls->session = NULL;
    }

    h2DataDestroyAfterSession(&ls->h2_data);
    httpReceiveDestroy(&ls->receive, ls->in_stream.pool);
    bufferstreamDestroy(&ls->in_stream);
    bufferqueueDestroy(&ls->pending_up);
    bufferbudgetAssertEmpty(&ls->pending_up_budget);
    contextqueueDestroy(&ls->events_down);

    memoryZeroAligned32(ls, tunnelGetCorrectAlignedLineStateSize(sizeof(*ls)));
}

bool httpclientQueuePendingUp(line_t *l, httpclient_lstate_t *ls, sbuf_t *buf)
{
    if (bufferqueueTryPushBack(&ls->pending_up, &buf))
        return true;
    const buffer_budget_cost_t usage           = bufferbudgetGetUsage(&ls->pending_up_budget);
    const buffer_budget_cost_t limits          = bufferbudgetGetLimits(&ls->pending_up_budget);
    const size_t               incoming_bytes  = sbufGetLength(buf);
    const size_t               incoming_charge = sbufGetQueueCharge(buf);
    LOGW("HttpClient: refusing pending payload: %s "
         "(retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%zu, retained_charge_bytes=%zu, "
         "incoming_charge_bytes=%zu, limit_charge_bytes=%zu)",
         incoming_bytes > limits.bytes - usage.bytes      ? "byte budget exceeded"
         : incoming_charge > limits.charge - usage.charge ? "storage charge budget exceeded"
                                                          : "queue admission failed",
         usage.bytes,
         incoming_bytes,
         limits.bytes,
         usage.charge,
         incoming_charge,
         limits.charge);
    lineReuseBuffer(l, buf);
    return false;
}
