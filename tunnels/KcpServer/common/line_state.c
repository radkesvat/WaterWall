#include "structure.h"

#include "loggers/network_logger.h"

void kcpserverCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    kcpserver_lstate_t *ls = lineGetState(line, t);
    if (ls->kind == kKcpServerService)
    {
        kcpserver_session_t *session = ls->session;
        if (reason == kLineCleanupAbort && session->service == line)
        {
            session->service = NULL;
            kcpSessionAbort(session->engine, kKcpAborted);
        }
        assert(! session->service);
        lineZeroState(ls, sizeof(*ls));
        kcpSessionRelease(session->engine);
    }
    else if (ls->kind == kKcpServerCarrier)
    {
        kcpserver_carrier_t *carrier = ls->carrier;
        if (carrier->active)
            kcpserverCarrierClose(carrier, false);
        carrier->line = NULL;
        lineZeroState(ls, sizeof(*ls));
        kcpserverCarrierRelease(carrier);
    }
    // A refused carrier can retire before publication.
}

void kcpserverCarrierRetain(kcpserver_carrier_t *carrier)
{
    assert(carrier != NULL && carrier->refs > 0 && carrier->refs < UINT32_MAX);
    ++carrier->refs;
}

void kcpserverCarrierRelease(kcpserver_carrier_t *carrier)
{
    assert(carrier != NULL && carrier->refs > 0);
    if (--carrier->refs == 0)
    {
        assert(! carrier->active && carrier->sessions == NULL && carrier->pending_timer == NULL &&
               carrier->carrier_read_holds == 0);
        memoryFree(carrier);
    }
}

static void pendingExpired(wtimer_t *timer)
{
    kcpserver_carrier_t *carrier = weventGetUserdata(timer);
    assert(carrier != NULL && carrier->active && carrier->pending_timer == timer);
    uint64_t now = wloopNowMonotonicMS(weventGetLoop(timer));
    if (now < carrier->pending_deadline)
    {
        uint32_t delay = (uint32_t) min(carrier->pending_deadline - now, (uint64_t) UINT32_MAX);
        if (! wtimerReset(timer, max(1U, delay)))
        {
            kcpserverCarrierClose(carrier, true);
        }
    }
    else
    {
        carrier->pending = false;
        wtimerDeleteAndClear(&carrier->pending_timer);
        if (carrier->sessions == NULL)
        {
            kcpserverCarrierClose(carrier, true);
        }
    }
}

bool kcpserverArmPending(kcpserver_carrier_t *carrier, uint64_t deadline)
{
    uint64_t now              = wloopNowMonotonicMS(getWorkerLoop(carrier->wid));
    uint32_t delay            = (uint32_t) min(deadline > now ? deadline - now : 1, (uint64_t) UINT32_MAX);
    carrier->pending_deadline = deadline;
    if (carrier->pending_timer != NULL)
    {
        return wtimerReset(carrier->pending_timer, max(1U, delay));
    }
    carrier->pending_timer = wtimerAdd(getWorkerLoop(carrier->wid), pendingExpired, max(1U, delay), INFINITE);
    if (carrier->pending_timer == NULL)
    {
        return false;
    }
    weventSetUserData(carrier->pending_timer, carrier);
    return true;
}

bool kcpserverLinestateInitialize(kcpserver_lstate_t *ls, line_t *l, tunnel_t *t)
{
    kcpserver_tstate_t *ts = tunnelGetState(t);
    assert(lineIsOnCurrentWorker(l) && lineGetWID(l) < ts->workers_count);
    if (atomicLoadRelaxed(&ts->stopping) || ts->workers[lineGetWID(l)].quiescing)
    {
        return false;
    }
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportUdp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportUdp);
        return false;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportUdp);

    kcpserver_carrier_t *carrier = memoryAllocateZero(sizeof(*carrier));
    carrier->tunnel              = t;
    carrier->line                = l;
    carrier->pool                = lineGetBufferPool(l);
    carrier->wid                 = lineGetWID(l);
    carrier->refs                = 1;
    carrier->active              = true;
    uint64_t now = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l)));
    if (! kcpserverArmPending(carrier, kcpDeadline(now, ts->options.no_recv_timeout_ms)))
    {
        carrier->active = false;
        kcpserverCarrierRelease(carrier);
        return false;
    }
    kcpserver_worker_t *worker = &ts->workers[lineGetWID(l)];
    carrier->next              = worker->carriers;
    if (carrier->next != NULL)
    {
        carrier->next->prev = carrier;
    }
    worker->carriers = carrier;
    *ls              = (kcpserver_lstate_t) {.kind = kKcpServerCarrier, .carrier = carrier};
    return true;
}

void kcpserverCarrierClose(kcpserver_carrier_t *carrier, bool notify_owner)
{
    if (! carrier->active)
    {
        /* Received Finish won a previously requested local close. */
        assert(! notify_owner);
        return;
    }
    carrier->active            = false;
    carrier->pending           = false;
    tunnel_t           *t      = carrier->tunnel;
    line_t             *line   = carrier->line;
    kcpserver_tstate_t *ts     = tunnelGetState(t);
    kcpserver_worker_t *worker = &ts->workers[carrier->wid];
    if (carrier->prev != NULL)
    {
        carrier->prev->next = carrier->next;
    }
    else
    {
        assert(worker->carriers == carrier);
        worker->carriers = carrier->next;
    }
    if (carrier->next != NULL)
    {
        carrier->next->prev = carrier->prev;
    }
    carrier->prev = carrier->next = NULL;
    wtimerDeleteAndClear(&carrier->pending_timer);
    /* Abort every engine and detach every service before calling either neighbor.
     * A service peer can still Finish a sibling while the notifications run. */
    struct service_end
    {
        line_t *line;
        bool    finish;
    } services[kKcpMaximumSessions];
    // Only incoming carrier Finish can preserve a reply after ordered CLOSE.
    // Local failures and forced cleanup still abort every attached service.
    const bool incoming_finish = ! notify_owner && ! line->aborting;
    size_t     count           = 0;
    while (carrier->sessions != NULL)
    {
        kcpserver_session_t *session = carrier->sessions;
        if (session->service != NULL)
        {
            line_t *service  = session->service;
            session->service = NULL;
            lineRef(service);
            assert(count < ARRAY_SIZE(services));
            const bool finish = incoming_finish && kcpSessionCanFinishReader(session->engine) &&
                                ! tunnelReceiverPayloadPending(t, service, false);
            services[count++] = (struct service_end) {.line = service, .finish = finish};
        }
        kcpSessionAbort(session->engine, kKcpAborted);
    }
    if (notify_owner)
        tunnelCloseFrom(t, line);

    for (size_t i = 0; i < count; ++i)
    {
        line_t *service = services[i].line;
        if (services[i].finish)
            tunnelCloseFrom(t, service);
        else
            tunnelFailLine(t, service);
        lineUnref(service);
    }
}
