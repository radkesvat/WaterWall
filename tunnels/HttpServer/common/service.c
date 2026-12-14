#include "structure.h"

void httpserverCopyObservedIpDomain(address_context_t *dest, const address_context_t *source)
{
    /* The generic endpoint copy selects either the IP or the domain. This
     * companion continues the same route, including a name observed on an IP. */
    if (source->type_ip && source->domain != NULL)
    {
        const bool copied = addresscontextSetObservedDomain(dest, (const uint8_t *) source->domain, source->domain_len);
        assert(copied);
        discard copied;
        dest->domain_resolved = source->domain_resolved;
    }
}

/* The wire and service share a worker, never an allocation lifetime. All links
 * and the owned inventory are published before next Init can call back. */
bool httpserverServiceStart(tunnel_t *t, line_t *wire)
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
        return false;
    }

    line_t              *service    = lineCreateForTunnel(t, wid);
    httpserver_lstate_t *service_ls = lineGetState(service, t);
    *service_ls =
        (httpserver_lstate_t) {.tunnel = t, .line = service, .line_role = kHttpServerLineService, .wire_line = wire};
    wire_ls->service_line = service;
    list_add(&service_ls->split_entry, &worker->main_lines);

    lineCopyContext(service, wire);
    httpserverCopyObservedIpDomain(lineGetSourceAddressContext(service), lineGetSourceAddressContext(wire));
    httpserverCopyObservedIpDomain(lineGetDestinationAddressContext(service), lineGetDestinationAddressContext(wire));
    memoryCopy(service->active_tunnels_mask, wire->active_tunnels_mask, sizeof(service->active_tunnels_mask));
    /* The service continues the original route. Protocol/lifetime storage and
     * the wire's transport-close policy remain independent. */
    const line_mark_t *mark = lineGetMark(wire);
    if (mark != NULL)
        lineSetMark(service, mark);
    service->fallback_mode          = wire->fallback_mode;
    service->prefer_ordinary_read_u = wire->prefer_ordinary_read_u;
    service->prefer_ordinary_read_d = wire->prefer_ordinary_read_d;

    lineRef(wire);
    discard    lineCallWithRef(service, tunnelNextUpStreamInit, t);
    const bool active = lineIsAlive(wire) && wire_ls->line == wire;
    lineUnref(wire);
    return active;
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
        /* A wire callback can enter the service sender's still-active close.
         * Only the distinct wire's final output waits; service dies below. */
        httpserverQueueClose(t, wire, kHttpServerSplitCloseResponse);
    }
    httpserverLinestateDestroy(ls);
    lineDestroy(service);
}

void httpserverServiceClose(tunnel_t *t, line_t *service, bool notify_next)
{
    httpserver_lstate_t *ls = lineGetState(service, t);
    assert(ls->line_role == kHttpServerLineService);
    line_t *wire = detachService(t, service, ls);
    if (wire != NULL)
        httpserverQueueClose(t, wire, kHttpServerSplitCloseFinish);
    lineRef(service);
    httpserverLinestateDestroy(ls);
    if (notify_next)
        tunnelNextUpStreamFinish(t, service);
    lineDestroy(service);
    lineUnref(service);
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
    notify_prev             = notify_prev && ! ls->prev_finished;
    httpserverWireDetachService(t, ls);
    lineRef(wire);
    httpserverLinestateDestroy(ls);
    if (notify_prev)
        tunnelPrevDownStreamFinish(t, wire);
    lineUnref(wire);
}
