#include "structure.h"

#include "loggers/network_logger.h"

void httpclientLinestateInitialize(httpclient_lstate_t *ls, tunnel_t *t, line_t *l)
{
    *ls = (httpclient_lstate_t) {.tunnel        = t,
                                 .line          = l,
                                 .in_stream     = bufferstreamCreate(lineGetBufferPool(l), 0),
                                 .events_down   = contextqueueCreate(),
                                 .runtime_proto = kHttpClientRuntimeUnknown,
                                 .h1_body_mode  = kHttpClientH1BodyNone,
                                 .split_role    = kHttpClientSplitRoleNone};
    bufferqueueInitEmpty(&ls->pending_up);
    bufferbudgetInit(&ls->pending_up_budget,
                     (buffer_budget_cost_t) {kHttpClientPendingMaxBytes, kHttpClientPendingMaxCharge});
    bufferqueueAttachBudget(&ls->pending_up, &ls->pending_up_budget);
    const httpclient_tstate_t *ts = tunnelGetState(t);
    h2DataInit(&ls->h2_data, lineGetBufferPool(l), kHttpClientHttp2DataBytes, ts->h2_limits.data_limit);
    h2OutputInit(&ls->h2_output, t, l, true, httpclientResumeHttp2, ls);
    list_init(&ls->split_close_node);
}

void httpclientLinestateDestroy(httpclient_lstate_t *ls)
{
    if (ls->line_role == kHttpClientLineApplication)
    {
        lineZeroState(ls, sizeof(*ls));
        return;
    }
    tunnelCancelFeedback(&ls->startup.release);
    h2OutputDestroy(&ls->h2_output);
    httpclientSplitCancelStartup(ls);
    closeDrainEnd(&ls->detached_upload);
    httpclientOwnedLineUnlink(ls);
    list_del_init(&ls->split_close_node);
    tunnelCancelFeedback(&ls->split_output);
    if (ls->session != NULL)
    {
        nghttp2_session_del(ls->session);
        ls->session = NULL;
    }

    h2DataDestroyAfterSession(&ls->h2_data);
    httpReceiveDestroy(&ls->receive, ls->in_stream.pool);
    bufferstreamDestroy(&ls->in_stream);
    if (ls->upload_body != NULL)
        lineReuseBuffer(ls->line, ls->upload_body);
    bufferqueueDestroy(&ls->pending_up);
    bufferbudgetAssertEmpty(&ls->pending_up_budget);
    contextqueueDestroy(&ls->events_down);

    lineZeroState(ls, sizeof(*ls));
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

void httpclientCleanupLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (ls->line == NULL)
        return;

    /* Abort bypasses Finish. Unpublish both directions before failing
     * any still-associated application or carrier. */
    if (reason == kLineCleanupAbort)
    {
        if (ls->split_role != kHttpClientSplitRoleNone)
            httpclientSplitAbort(t, l);
        else if (ls->carrier_line)
        {
            httpclient_lstate_t *wire = lineGetState(ls->carrier_line, t);
            wire->application_line    = NULL;
            h2OutputDetachSource(&wire->h2_output);
            tunnelFailLine(t, ls->carrier_line);
        }
        else if (ls->application_line)
        {
            httpclient_lstate_t *application = lineGetState(ls->application_line, t);
            application->carrier_line        = NULL;
            tunnelFailLine(t, ls->application_line);
        }
    }
    httpclientLinestateDestroy(ls);
}
