#include "structure.h"

#include "loggers/network_logger.h"

void httpserverLinestateInitialize(httpserver_lstate_t *ls, tunnel_t *t, line_t *l)
{
    *ls = (httpserver_lstate_t) {.tunnel        = t,
                                 .line          = l,
                                 .in_stream     = bufferstreamCreate(lineGetBufferPool(l), 0),
                                 .events_up     = contextqueueCreate(),
                                 .runtime_proto = kHttpServerRuntimeUnknown,
                                 .h1_body_mode  = kHttpServerH1BodyNone,
                                 .split_role    = kHttpServerSplitRoleNone};
    bufferqueueInitEmpty(&ls->pending_down);
    bufferbudgetInit(&ls->pending_down_budget,
                     (buffer_budget_cost_t) {kHttpServerPendingBytes, kHttpServerPendingCharge});
    bufferqueueAttachBudget(&ls->pending_down, &ls->pending_down_budget);
    const httpserver_tstate_t *ts = tunnelGetState(t);
    h2DataInit(&ls->h2_data, lineGetBufferPool(l), kTunnelPayloadHandoffBytes, ts->h2_limits.data_limit);
}

void httpserverLinestateDestroy(httpserver_lstate_t *ls)
{
    if (ls->transport_entry.next != NULL)
        list_del(&ls->transport_entry);
    if (ls->split_entry.next != NULL)
    {
        list_del(&ls->split_entry);
    }
    if (ls->line_role == kHttpServerLineService)
    {
        assert(ls->wire_line == NULL && ls->service_line == NULL);
        lineZeroState(ls, sizeof(*ls));
        return;
    }
    assert(ls->service_line == NULL);
    tunnelCancelFeedback(&ls->source_resume);
    tunnelCancelFeedback(&ls->h2_output.wake);
    if (ls->split_role == kHttpServerSplitRoleUpload && ls->split_close != kHttpServerSplitCloseNone &&
        ls->split_download_line)
        lineUnref(ls->split_download_line);
    httpserverCancelCloseDrain(ls);
    if (ls->session != NULL)
    {
        nghttp2_session_del(ls->session);
        ls->session = NULL;
    }

    h2DataDestroyAfterSession(&ls->h2_data);
    httpReceiveDestroy(&ls->receive, ls->in_stream.pool);
    bufferstreamDestroy(&ls->in_stream);
    if (ls->response_body != NULL)
        lineReuseBuffer(ls->line, ls->response_body);
    bufferqueueDestroy(&ls->pending_down);
    bufferbudgetAssertEmpty(&ls->pending_down_budget);
    contextqueueDestroy(&ls->events_up);

    lineZeroState(ls, sizeof(*ls));
}

void httpserverCleanupLine(tunnel_t *t, line_t *l)
{
    httpserverLinestateDestroy(lineGetState(l, t));
}
