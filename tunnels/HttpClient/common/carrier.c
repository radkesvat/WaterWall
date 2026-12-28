#include "structure.h"

#include "loggers/network_logger.h"

bool httpclientUsesOwnedCarrier(const httpclient_tstate_t *ts)
{
    return ts->stay_alive && httpclientUsesHttp2(ts);
}

void httpclientOwnedLineRegister(httpclient_lstate_t *ls)
{
    httpclient_tstate_t *ts  = tunnelGetState(ls->tunnel);
    const wid_t          wid = lineGetWID(ls->line);
    assert(currentThreadOwnsWorker(wid) && wid < ts->worker_count);
    httpclient_worker_state_t *ws = &ts->workers[wid];
    ls->inventory_next            = ws->owned_lines;
    if (ls->inventory_next != NULL)
        ls->inventory_next->inventory_prev = ls;
    ws->owned_lines = ls;
}

void httpclientOwnedLineUnlink(httpclient_lstate_t *ls)
{
    if (ls->line_role != kHttpClientLineCarrier && ls->split_role != kHttpClientSplitRoleUpload &&
        ls->split_role != kHttpClientSplitRoleDownload)
        return;
    httpclient_tstate_t *ts  = tunnelGetState(ls->tunnel);
    const wid_t          wid = lineGetWID(ls->line);
    assert(currentThreadOwnsWorker(wid) && wid < ts->worker_count);
    httpclient_worker_state_t *ws = &ts->workers[wid];
    if (ls->inventory_prev != NULL)
        ls->inventory_prev->inventory_next = ls->inventory_next;
    else
    {
        assert(ws->owned_lines == ls);
        ws->owned_lines = ls->inventory_next;
    }
    if (ls->inventory_next != NULL)
        ls->inventory_next->inventory_prev = ls->inventory_prev;
}

static void closeCarrier(tunnel_t *t, line_t *carrier, bool received)
{
    httpclient_lstate_t *ls = lineGetState(carrier, t);
    assert(ls->line_role == kHttpClientLineCarrier);
    line_t *application  = ls->application_line;
    ls->application_line = NULL;
    ls->next_finished    = true;
    ls->prev_finished    = true;
    if (application)
    {
        lineRef(application);
        httpclient_lstate_t *app = lineGetState(application, t);
        assert(app->carrier_line == carrier);
        app->carrier_line = NULL;
    }

    h2OutputDetachSource(&ls->h2_output);
    httpReceiveUnlink(&ls->receive);
    if (! received)
        tunnelCloseFrom(t, carrier);
    if (application)
    {
        if (lineCanStartWork(application, t))
            httpclientCloseDetachedApplication(t, application);
        lineUnref(application);
    }
}

void httpclientCarrierClose(tunnel_t *t, line_t *carrier)
{
    closeCarrier(t, carrier, false);
}

void httpclientCarrierFinish(tunnel_t *t, line_t *carrier)
{
    closeCarrier(t, carrier, true);
}

/* The application can retire while h2c or extended CONNECT is
 * pending. These accepted uploads survive that source on the carrier. */
bool httpclientQueueCarrierUpload(line_t *l, httpclient_lstate_t *ls, sbuf_t *buf)
{
    assert(ls->line_role == kHttpClientLineCarrier);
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

void httpclientCarrierStart(tunnel_t *t, line_t *application)
{
    httpclient_lstate_t *app_ls = lineGetState(application, t);
    const wid_t          wid    = lineGetWID(application);
    httpclient_tstate_t *ts     = tunnelGetState(t);
    if (ts->workers[wid].split_stopping)
    {
        tunnelCloseFrom(t, application);
        return;
    }

    line_t              *carrier = lineCreateForTunnel(t, wid);
    httpclient_lstate_t *ls      = lineGetState(carrier, t);
    httpclientLinestateInitialize(ls, t, carrier);
    /* The carrier alone owns the parser, queues and nghttp2 session. */
    *app_ls = (httpclient_lstate_t) {
        .tunnel = t, .line = application, .line_role = kHttpClientLineApplication, .carrier_line = carrier};
    ls->line_role           = kHttpClientLineCarrier;
    ls->application_line    = application;

    bufferbudgetInit(&ls->pending_up_budget,
                     (buffer_budget_cost_t) {kHttpClientPendingMaxBytes, kHttpClientPendingMaxCharge});
    bufferqueueAttachBudget(&ls->pending_up, &ls->pending_up_budget);

    lineCopyIngressContext(carrier, application);
    *lineGetDestinationAddressContext(carrier) = addresscontextSnapshot(lineGetDestinationAddressContext(application));

    httpclientOwnedLineRegister(ls);
    httpclientLinkReader(ls, application);

    /* Carrier Init and its opening bytes wait behind this application
     * callback. No upload or Finish can have run on the new association. */
    httpclientStartTransport(t, carrier);
}

void httpclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    assert(currentThreadOwnsWorker(wid));
    httpclient_tstate_t       *ts       = tunnelGetState(t);
    httpclient_worker_state_t *ws       = &ts->workers[wid];
    discard                    context;
    ws->split_stopping                  = true;
    if (wloopDeferPending(&ws->split_close_deferred))
        discard wloopDeferCancel(getWorkerLoop(wid), &ws->split_close_deferred);
    /* WW has canceled all continuations. Idle carriers and split wires
     * still belong to this worker and must not start another drain. */
    while (ws->owned_lines != NULL)
        tunnelFailLine(t, ws->owned_lines->line);
}
