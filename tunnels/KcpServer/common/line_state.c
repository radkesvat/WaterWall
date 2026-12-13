#include "structure.h"

#include "loggers/network_logger.h"

void kcpserverLinestateDestroy(kcpserver_lstate_t *ls)
{
    lineZeroState(ls, sizeof(*ls));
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
        lineUnref(carrier->line);
        memoryFree(carrier);
    }
}

static void pendingExpired(wtimer_t *timer)
{
    kcpserver_carrier_t *carrier = weventGetUserdata(timer);
    assert(carrier != NULL && carrier->active && carrier->pending_timer == timer);
    kcpserverCarrierRetain(carrier);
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
    kcpserverCarrierRelease(carrier);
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
    kcpserverLinestateDestroy(ls);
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
    lineRef(l);
    bufferqueueInitEmpty(&carrier->input);
    bufferbudgetInit(&carrier->input_budget,
                     (buffer_budget_cost_t) {.bytes = kKcpInputByteLimit, .charge = kKcpInputChargeLimit});
    bufferqueueAttachBudget(&carrier->input, &carrier->input_budget);
    uint64_t now = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l)));
    if (! kcpserverArmPending(carrier, kcpDeadline(now, ts->options.no_recv_timeout_ms)))
    {
        carrier->active = false;
        bufferqueueDestroy(&carrier->input);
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
    assert(carrier->active);
    kcpserverCarrierRetain(carrier);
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
    bufferqueueDestroy(&carrier->input);
    bufferbudgetAssertEmpty(&carrier->input_budget);
    kcpserverLinestateDestroy(lineGetState(line, t));
    /* Abort every engine and detach every service before calling either neighbor.
     * A service peer can still Finish a sibling while the notifications run. */
    line_t *services[kKcpMaximumSessions];
    size_t  count = 0;
    while (carrier->sessions != NULL)
    {
        kcpserver_session_t *session = carrier->sessions;
        if (session->service != NULL && session->init_entered)
        {
            line_t *service  = session->service;
            session->service = NULL;
            lineRef(service);
            kcpserver_lstate_t *ls = lineGetState(service, t);
            *ls                    = (kcpserver_lstate_t) {.kind = kKcpServerRetiringService};
            assert(count < ARRAY_SIZE(services));
            services[count++] = service;
        }
        kcpSessionAbort(session->engine, kKcpAborted);
    }
    /* The carrier's UDP owner closes its read admission before service Finish. */
    if (notify_owner)
    {
        tunnelPrevDownStreamFinish(t, line);
    }
    for (size_t i = 0; i < count; ++i)
    {
        line_t *service = services[i];
        if (lineIsAlive(service))
        {
            kcpserver_lstate_t *ls = lineGetState(service, t);
            assert(ls->kind == kKcpServerRetiringService);
            kcpserverLinestateDestroy(ls);
            tunnelNextUpStreamFinish(t, service);
            lineDestroy(service);
        }
        lineUnref(service);
    }
    kcpserverCarrierRelease(carrier); // Published carrier/root ownership.
    kcpserverCarrierRelease(carrier); // Call-local guard.
}
