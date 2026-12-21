#include "structure.h"

/* The wire and service share a worker, never an allocation lifetime. All links
 * and the owned inventory are published before next Init can call back. */
void httpserverServiceStart(tunnel_t *t, line_t *wire)
{
    httpserver_tstate_t *ts      = tunnelGetState(t);
    httpserver_lstate_t *wire_ls = lineGetState(wire, t);
    const wid_t          wid     = lineGetWID(wire);
    assert(lineIsOnCurrentWorker(wire) && wid < ts->split_worker_count);
    httpserver_split_worker_t *worker = &ts->split_workers[wid];
    wire_ls->line_role                = kHttpServerLineWire;
    if (worker->stopping)
    {
        httpserverWireClose(t, wire, true);
        return;
    }

    list_add(&wire_ls->transport_entry, &worker->transports);
    line_t              *service    = lineCreateForTunnel(t, wid);
    httpserver_lstate_t *service_ls = lineGetState(service, t);
    *service_ls =
        (httpserver_lstate_t) {.tunnel = t, .line = service, .line_role = kHttpServerLineService, .wire_line = wire};
    wire_ls->service_line = service;
    list_add(&service_ls->split_entry, &worker->main_lines);

    lineCopyIngressContext(service, wire);
    /* Preserve an observed name even when this destination is already numeric.
     * Each new service has its own creator and starts with fresh slot masks. */
    *lineGetDestinationAddressContext(service) = addresscontextSnapshot(lineGetDestinationAddressContext(wire));
    /* The service continues the original route. Protocol/lifetime storage and
     * the wire's transport-close policy remain independent. */
    const line_mark_t *mark = lineGetMark(wire);
    if (mark != NULL)
        lineSetMark(service, mark);
    service->fallback_mode          = wire->fallback_mode;
    service->prefer_ordinary_read_upstream   = wire->prefer_ordinary_read_upstream;
    service->prefer_ordinary_read_downstream = wire->prefer_ordinary_read_downstream;

    tunnelNextUpstreamInit(t, service);
}

static line_t *detachService(tunnel_t *t, line_t *service, httpserver_lstate_t *service_ls)
{
    discard service; /* The exact association check below is debug-only. */
    line_t *wire          = service_ls->wire_line;
    service_ls->wire_line = NULL;
    if (wire != NULL)
    {
        httpserver_lstate_t *wire_ls = lineGetState(wire, t);
        assert(wire_ls->line_role == kHttpServerLineWire && wire_ls->service_line == service);
        tunnelCancelFeedback(&wire_ls->source_resume);
        wire_ls->service_line  = NULL;
        wire_ls->next_finished = true;
    }
    return wire;
}

void httpserverServiceFinish(tunnel_t *t, line_t *service)
{
    httpserver_lstate_t *ls = lineGetState(service, t);
    assert(ls->line_role == kHttpServerLineService);
    line_t *wire = detachService(t, service, ls);
    if (wire != NULL)
    {
        httpserver_lstate_t *wire_ls = lineGetState(wire, t);
        if (wire_ls->runtime_proto == kHttpServerRuntimeHttp2 || httpserverWireWaitingForRequest(wire_ls))
            httpserverStartCloseDrain(wire_ls);
        /* Transfer final output to the wire owner before retiring the service.
         * Its queued DATA and any unread request remain on that wire. */
        httpserverQueueClose(t, wire, kHttpServerSplitCloseResponse);
    }
    httpserverLinestateDestroy(ls);
}

void httpserverServiceClose(tunnel_t *t, line_t *service)
{
    httpserver_lstate_t *ls = lineGetState(service, t);
    assert(ls->line_role == kHttpServerLineService);
    line_t *wire = detachService(t, service, ls);
    if (wire != NULL)
        httpserverQueueClose(t, wire, kHttpServerSplitCloseFinish);
    tunnelCloseFrom(t, service, httpserverCleanupLine);
}

void httpserverWireDetachService(tunnel_t *t, httpserver_lstate_t *ls)
{
    assert(ls->line_role == kHttpServerLineWire);
    line_t *service = ls->service_line;
    if (service != NULL)
    {
        httpserver_lstate_t *service_ls = lineGetState(service, t);
        discard              detachService(t, service, service_ls);
        /* No callback on the service until the exact wire close has unwound.
         * Its independent Finish or worker Stop can settle the same entry. */
        httpserverQueueClose(t, service, kHttpServerSplitCloseFinish);
    }
}

void httpserverWireClose(tunnel_t *t, line_t *wire, bool notify_prev)
{
    httpserver_lstate_t *ls = lineGetState(wire, t);
    httpserverWireDetachService(t, ls);
    ls->prev_finished = true;
    ls->next_finished = true;
    if (notify_prev)
        tunnelCloseFrom(t, wire, httpserverCleanupLine);
    else
        httpserverLinestateDestroy(ls);
}
