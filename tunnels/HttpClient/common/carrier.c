#include "structure.h"

bool httpclientUsesOwnedCarrier(const httpclient_tstate_t *ts)
{
    return ts->start_mode == kHttpClientStartHttp2 || ts->start_mode == kHttpClientStartH2c;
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

    /* A received Finish can supersede a queued sibling close. Retire only
     * its sender's slot here. The other line keeps its own cleanup. */
    if (received)
        httpclientLinestateDestroy(ls);
    else
        tunnelCloseFrom(t, carrier, httpclientCleanupLine);
    if (application)
    {
        if (lineCanStartWork(application, t))
            tunnelCloseFrom(t, application, httpclientCleanupLine);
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

void httpclientCarrierStart(tunnel_t *t, line_t *application)
{
    httpclient_lstate_t *app_ls = lineGetState(application, t);
    const wid_t          wid    = lineGetWID(application);
    httpclient_tstate_t *ts     = tunnelGetState(t);
    if (ts->workers[wid].split_stopping)
    {
        tunnelCloseFrom(t, application, NULL);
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

    lineCopyIngressContext(carrier, application);
    *lineGetDestinationAddressContext(carrier) = addresscontextSnapshot(lineGetDestinationAddressContext(application));

    httpclientOwnedLineRegister(ls);

    /* Carrier Init and its opening bytes wait behind this application
     * callback. No upload or Finish can have run on the new association. */
    httpclientStartTransport(t, carrier);
}

void httpclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    assert(currentThreadOwnsWorker(wid));
    httpclient_tstate_t       *ts       = tunnelGetState(t);
    httpclient_worker_state_t *ws       = &ts->workers[wid];
    const bool                 graceful = context != NULL && context->close_policy == kWwLifecycleCloseGraceful;
    ws->split_stopping                  = true;
    if (wloopDeferPending(&ws->split_close_deferred))
        discard wloopDeferCancel(getWorkerLoop(wid), &ws->split_close_deferred);
    while (ws->owned_lines != NULL)
    {
        httpclientSplitDrainCloses(ws, graceful);
        httpclient_lstate_t *ls = ws->owned_lines;
        if (ls == NULL)
            break;
        if (ls->line_role == kHttpClientLineCarrier)
            httpclientCarrierClose(t, ls->line);
        else
            httpclientSplitStop(t, ls->line, graceful);
    }
}
