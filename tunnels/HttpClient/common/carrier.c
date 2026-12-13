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

void httpclientCarrierClose(tunnel_t *t, line_t *carrier)
{
    httpclient_lstate_t *ls = lineGetState(carrier, t);
    assert(ls->line_role == kHttpClientLineCarrier);
    lineRef(carrier);
    line_t              *application = ls->application_line;
    httpclient_lstate_t *app_ls      = NULL;
    const bool           send_next   = ! ls->next_finished;
    if (application != NULL)
    {
        lineRef(application);
        app_ls = lineGetState(application, t);
        assert(app_ls->carrier_line == carrier);
        /* Closing next can independently finish the application through prev.
         * Keep its role available to that Finish after removing the carrier. */
        app_ls->carrier_line = NULL;
        ls->application_line = NULL;
    }
    httpclientLinestateDestroy(ls);
    if (send_next)
        tunnelNextUpStreamFinish(t, carrier);
    lineDestroy(carrier);
    if (application != NULL)
    {
        if (lineIsAlive(application) && app_ls->line_role == kHttpClientLineApplication)
        {
            httpclientLinestateDestroy(app_ls);
            tunnelPrevDownStreamFinish(t, application);
        }
        lineUnref(application);
    }
    lineUnref(carrier);
}

void httpclientCarrierStart(tunnel_t *t, line_t *application)
{
    httpclient_lstate_t *app_ls = lineGetState(application, t);
    const wid_t          wid    = lineGetWID(application);
    httpclient_tstate_t *ts     = tunnelGetState(t);
    if (ts->workers[wid].split_stopping)
    {
        tunnelPrevDownStreamFinish(t, application);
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
    ls->startup_in_progress = true;

    lineCopyContext(carrier, application);

    httpclientOwnedLineRegister(ls);

    lineRef(carrier);
    httpclientStartTransport(t, carrier);
    if (lineIsAlive(carrier))
    {
        ls->startup_in_progress = false;
        if (! httpclientTransportFlushPendingUp(t, carrier, ls))
        {
            if (lineIsAlive(carrier))
                httpclientCarrierClose(t, carrier);
        }
        else
            httpclientProgressClose(t, carrier, ls);
    }
    lineUnref(carrier);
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
