#include "traffic_shaper.h"

#include "loggers/internal_logger.h"
#include "splice_buffer.h"
#include "wloop_internal.h"
#include "worker_messages.h"

/* There is one route per whole datagram, including a prepared head which
 * still awaits a grant. A split stream always uses the live line context. */
struct traffic_shaper_route_s
{
    routing_context_t       route;
    traffic_shaper_route_t *next;
};

static size_t trafficshaperRouteCharge(const routing_context_t *route)
{
    return sizeof(traffic_shaper_route_t) - sizeof(*route) + routingcontextSnapshotCharge(route);
}

static traffic_shaper_route_t *trafficshaperTakeRoute(traffic_shaper_t *shaper)
{
    traffic_shaper_route_t *head = shaper->first_route;
    if (head != NULL)
    {
        shaper->first_route = head->next;
        if (head->next == NULL)
            shaper->last_route = NULL;
    }
    return head;
}

/* Cancellation owns only this independently synchronized token. It never
 * inspects line state, worker pools, or the provider. The owner detaches its
 * pointer before Finish/quiescence can reclaim embedded state. */
struct traffic_shaper_continuation_s
{
    atomic_uint       references;
    traffic_shaper_t *shaper;
};

static bool trafficshaperCostEmpty(buffer_budget_cost_t cost)
{
    return cost.bytes == 0 && cost.charge == 0;
}

static buffer_budget_cost_t trafficshaperCost(const traffic_shaper_t *shaper, const sbuf_t *buffer)
{
    return (buffer_budget_cost_t) {sbufGetLength(buffer),
                                   shaper->allocation_charge ? sbufGetAllocationCharge(buffer)
                                                             : sbufGetQueueCharge(buffer)};
}

static void trafficshaperLogRefusal(const traffic_shaper_t *shaper, log_rate_limiter_report_t report,
                                    traffic_shaper_refusal_sample_t sample)
{
    if (report.should_log)
        LOGW("TrafficShaper: refusing retained input (mode=%s, refusals=%llu, total_refusals=%llu, "
             "last_reason=%s, last_worker=%u, last_queued_items=%zu, last_used_bytes=%zu, last_incoming_bytes=%zu, "
             "limit_bytes=%zu, last_used_charge_bytes=%zu, last_incoming_charge_bytes=%zu, limit_charge_bytes=%zu, "
             "charge_basis=%s)",
             shaper->mode == kTrafficShaperDatagram ? "datagram" : "stream",
             (unsigned long long) report.events,
             (unsigned long long) report.total,
             sample.reason,
             (unsigned) sample.wid,
             sample.entries,
             sample.used.bytes,
             sample.incoming.bytes,
             sample.limits.bytes,
             sample.used.charge,
             sample.incoming.charge,
             sample.limits.charge,
             shaper->allocation_charge ? "allocation" : "queue");
}

static void trafficshaperRefused(traffic_shaper_t *shaper, buffer_budget_cost_t cost, const char *reason)
{
    const traffic_shaper_refusal_sample_t sample = {.used     = bufferbudgetGetUsage(shaper->budget),
                                                    .incoming = cost,
                                                    .limits   = bufferbudgetGetLimits(shaper->budget),
                                                    .entries  = trafficshaperPending(shaper),
                                                    .wid      = lineGetWID(shaper->line),
                                                    .reason   = reason};
    log_rate_limiter_report_t             report = {.should_log = true, .events = 1, .total = 1};
    if (shaper->mode == kTrafficShaperDatagram)
    {
        /* A datagram producer keeps sending after refusal; aggregate its
         * receive-burst losses, with an immediate first report and destroy flush. */
        shaper->last_refusal = sample;
        report               = logRateLimiterRecordImmediate(&shaper->admission_refusals, 1000);
    }
    trafficshaperLogRefusal(shaper, report, sample);
}

static bool trafficshaperReserve(traffic_shaper_t *shaper, buffer_budget_cost_t cost, bool required)
{
    if (! bufferbudgetTryAcquire(shaper->budget, cost))
    {
        if (required)
        {
            const buffer_budget_cost_t used   = bufferbudgetGetUsage(shaper->budget);
            const buffer_budget_cost_t limits = bufferbudgetGetLimits(shaper->budget);
            trafficshaperRefused(shaper,
                                 cost,
                                 cost.bytes > limits.bytes - used.bytes ? "local byte budget exceeded"
                                                                        : "local charge budget exceeded");
        }
        return false;
    }
    if (shaper->ops->reserve != NULL && ! shaper->ops->reserve(shaper->context, cost))
    {
        bufferbudgetRelease(shaper->budget, cost);
        return false;
    }
    shaper->retained_cost.bytes += cost.bytes;
    shaper->retained_cost.charge += cost.charge;
    return true;
}

static void trafficshaperRelease(traffic_shaper_t *shaper, buffer_budget_cost_t cost)
{
    assert(shaper->retained_cost.bytes >= cost.bytes && shaper->retained_cost.charge >= cost.charge);
    shaper->retained_cost.bytes -= cost.bytes;
    shaper->retained_cost.charge -= cost.charge;
    bufferbudgetRelease(shaper->budget, cost);
    if (shaper->ops->release != NULL && ! trafficshaperCostEmpty(cost))
        shaper->ops->release(shaper->context, cost);
}

size_t trafficshaperPending(const traffic_shaper_t *shaper)
{
    return (size_t) ww_sbuffer_queue_t_size(&shaper->queue.q) + (shaper->candidate != NULL);
}

static void trafficshaperNotify(traffic_shaper_t *shaper)
{
    if (shaper->ops->state_changed != NULL)
        shaper->ops->state_changed(
            shaper->context, trafficshaperPending(shaper) != 0, shaper->externally_paused || shaper->stopped);
}

static void trafficshaperContinuationUnref(traffic_shaper_continuation_t *continuation)
{
    if (atomicSubExplicit(&continuation->references, 1, memory_order_acq_rel) == 1)
        memoryFree(continuation);
}

static void trafficshaperDetachContinuation(traffic_shaper_t *shaper)
{
    traffic_shaper_continuation_t *continuation = shaper->continuation;
    if (continuation != NULL)
    {
        shaper->continuation = NULL;
        continuation->shaper = NULL;
        trafficshaperContinuationUnref(continuation);
    }
}

static void trafficshaperContinuationCancel(void *token, void *unused, void *reserved,
                                            worker_message_cancel_reason_e reason)
{
    discard unused;
    discard reserved;
    discard reason;
    trafficshaperContinuationUnref(token);
}

static void trafficshaperContinuationRun(void *worker, void *token, void *unused, void *reserved)
{
    discard                        worker;
    discard                        unused;
    discard                        reserved;
    traffic_shaper_continuation_t *continuation = token;
    traffic_shaper_t              *shaper       = continuation->shaper;
    if (shaper != NULL)
    {
        assert(shaper->continuation == continuation);
        trafficshaperDetachContinuation(shaper);
        trafficshaperDrain(shaper);
    }
    trafficshaperContinuationUnref(continuation);
}

void trafficshaperTimerCallback(wtimer_t *timer)
{
    traffic_shaper_t *shaper = weventGetUserdata(timer);
    assert(shaper != NULL && shaper->timer == timer && lineIsAlive(shaper->line));
    shaper->timer = NULL;
    trafficshaperDrain(shaper);
}

bool trafficshaperSchedule(traffic_shaper_t *shaper, uint32_t delay_ms)
{
    if (shaper->stopped)
        return false;
    if (delay_ms != 0)
    {
        /* One queued continuation already guarantees the next owner turn.
         * Let it recompute a wait instead of accumulating detached no-op tasks
         * while new input or configuration changes the required delay. */
        if (shaper->continuation != NULL)
            return true;
        if (shaper->timer != NULL)
        {
            const bool reset = wtimerReset(shaper->timer, delay_ms);
            if (! reset)
                LOGW("TrafficShaper: drain timer reset refused (worker=%u, delay_ms=%u, queued_items=%zu)",
                     (unsigned) lineGetWID(shaper->line),
                     delay_ms,
                     trafficshaperPending(shaper));
            return reset;
        }
        wtimer_t *timer = wtimerAdd(getWorkerLoop(lineGetWID(shaper->line)), trafficshaperTimerCallback, delay_ms, 1);
        if (timer == NULL)
        {
            LOGW("TrafficShaper: drain timer creation refused (worker=%u, delay_ms=%u, queued_items=%zu)",
                 (unsigned) lineGetWID(shaper->line),
                 delay_ms,
                 trafficshaperPending(shaper));
            return false;
        }
        shaper->timer = timer;
        weventSetUserData(timer, shaper);
        return true;
    }
    if (shaper->continuation != NULL)
        return true;
    if (shaper->timer != NULL)
    {
        weventSetUserData(shaper->timer, NULL);
        wtimerDelete(shaper->timer);
        shaper->timer = NULL;
    }
    traffic_shaper_continuation_t *continuation = memoryAllocate(sizeof(*continuation));
    atomic_init(&continuation->references, 2);
    continuation->shaper                   = shaper;
    shaper->continuation                   = continuation;
    /* The owner unlinks this token before reclaiming the embedded shaper.
     * A token is not a tunnel and must never serve as a line-task identity. */
    const worker_message_submit_result_e result =
        sendWorkerMessageForceQueueWithCleanup(lineGetWID(shaper->line),
                                               trafficshaperContinuationRun,
                                               trafficshaperContinuationCancel,
                                               continuation,
                                               NULL,
                                               NULL);
    if (result != kWorkerMessageSubmitAccepted)
    {
        LOGW("TrafficShaper: drain continuation submission refused (worker=%u, queued_items=%zu, result=%d)",
             (unsigned) lineGetWID(shaper->line),
             trafficshaperPending(shaper),
             (int) result);
        /* Synchronous cancellation released only its token reference. */
        trafficshaperDetachContinuation(shaper);
        return false;
    }
    return true;
}

void trafficshaperInit(traffic_shaper_t *shaper, line_t *line, tunnel_t *owner, buffer_budget_t *budget,
                       const traffic_shaper_ops_t *ops, void *context, traffic_shaper_mode_t mode, uint32_t yield_ms,
                       bool allocation_charge)
{
    assert(owner != NULL && line != NULL && budget != NULL && ops != NULL && ops->preview != NULL &&
           ops->commit != NULL && ops->forward != NULL && ops->pressure != NULL && ops->close != NULL);
    *shaper = (traffic_shaper_t) {.budget            = budget,
                                  .ops               = ops,
                                  .context           = context,
                                  .line              = line,
                                  .owner             = owner,
                                  .yield_ms          = yield_ms,
                                  .mode              = mode,
                                  .allocation_charge = allocation_charge};
    bufferqueueInitEmpty(&shaper->queue);
}

void trafficshaperQuiesce(traffic_shaper_t *shaper)
{
    shaper->stopped = true;
    if (shaper->timer != NULL)
    {
        weventSetUserData(shaper->timer, NULL);
        wtimerDelete(shaper->timer);
        shaper->timer = NULL;
    }
    trafficshaperDetachContinuation(shaper);
    trafficshaperNotify(shaper);
}

void trafficshaperDiscardPending(traffic_shaper_t *shaper)
{
    assert(shaper->stopped);
    if (shaper->candidate != NULL)
    {
        lineReuseBuffer(shaper->line, shaper->candidate);
        shaper->candidate = NULL;
    }
    traffic_shaper_route_t *route;
    while ((route = trafficshaperTakeRoute(shaper)) != NULL)
    {
        routingcontextReset(&route->route);
        memoryFree(route);
    }
    bufferqueueDestroy(&shaper->queue);
    trafficshaperRelease(shaper, shaper->retained_cost);
    trafficshaperNotify(shaper);
}

void trafficshaperDestroy(traffic_shaper_t *shaper)
{
    trafficshaperLogRefusal(shaper, logRateLimiterFlush(&shaper->admission_refusals), shaper->last_refusal);
    trafficshaperQuiesce(shaper);
    trafficshaperDiscardPending(shaper);
}

static void trafficshaperForward(traffic_shaper_t *shaper, sbuf_t *buffer, bool close_after,
                                 traffic_shaper_route_t *route)
{
    const traffic_shaper_ops_t *ops     = shaper->ops;
    void                       *context = shaper->context;
    line_t                     *line    = shaper->line;
    if (! close_after && route == NULL)
    {
        ops->forward(context, buffer);
        return;
    }
    /* A grant settlement can initiate local close inside forward. Hold
     * through restoration and settle queued effects only on the live route. */
    tunnel_t *owner = shaper->owner;
    wloop_t  *loop  = getCurrentWorker()->loop;
    wloopEnterOperation();
    lineRef(line);
    if (route != NULL)
    {
        routing_context_t saved = line->routing_context;
        line->routing_context   = route->route;
        memoryFree(route);
        ops->forward(context, buffer);
        routingcontextReset(&line->routing_context);
        line->routing_context = saved;
    }
    else
        ops->forward(context, buffer);
    if (close_after && lineCanStartWork(line, owner))
        ops->close(context);
    lineUnref(line);
    wloopLeaveOperation(loop);
}

static void trafficshaperClose(traffic_shaper_t *shaper)
{
    shaper->ops->close(shaper->context);
}

static bool trafficshaperSchedulePreview(traffic_shaper_t *shaper, traffic_shaper_preview_t preview)
{
    return trafficshaperSchedule(shaper, preview.retry_ms != 0 ? preview.retry_ms : shaper->yield_ms);
}

traffic_shaper_submit_t trafficshaperSubmit(traffic_shaper_t *shaper, sbuf_t *buffer)
{
    if (shaper->stopped)
        return kTrafficShaperRefused;
    const size_t length = sbufGetLength(buffer);
    if (! shaper->externally_paused && trafficshaperPending(shaper) == 0)
    {
        traffic_shaper_preview_t preview = shaper->ops->preview(shaper->context, length, false);
        if (preview.reject)
        {
            lineReuseBuffer(shaper->line, buffer);
            trafficshaperClose(shaper);
            return kTrafficShaperConsumed;
        }
        if (preview.bytes >= length && preview.retry_ms == 0)
        {
            traffic_shaper_commit_t result = shaper->ops->commit(shaper->context, length, false, false);
            if (result == kTrafficShaperForward || result == kTrafficShaperForwardClose)
            {
                trafficshaperForward(shaper, buffer, result == kTrafficShaperForwardClose, NULL);
                return kTrafficShaperConsumed;
            }
            if (result == kTrafficShaperReject)
            {
                lineReuseBuffer(shaper->line, buffer);
                trafficshaperClose(shaper);
                return kTrafficShaperConsumed;
            }
        }
    }

    const routing_context_t *route =
        shaper->mode == kTrafficShaperDatagram || shaper->line->is_packet_line ? &shaper->line->routing_context : NULL;
    buffer_budget_cost_t cost = trafficshaperCost(shaper, buffer);
    if (route != NULL)
    {
        size_t extra = trafficshaperRouteCharge(route);
        if (extra > SIZE_MAX - cost.charge)
            return kTrafficShaperRefused;
        cost.charge += extra;
    }
    if (! trafficshaperReserve(shaper, cost, true))
    {
        trafficshaperNotify(shaper);
        return kTrafficShaperRefused;
    }
    if (! bufferqueueTryPushBack(&shaper->queue, &buffer))
    {
        trafficshaperRelease(shaper, cost);
        trafficshaperRefused(shaper, cost, "queue metadata capacity refused");
        trafficshaperNotify(shaper);
        return kTrafficShaperRefused;
    }
    if (route != NULL)
    {
        traffic_shaper_route_t *entry = memoryAllocate(sizeof(*entry));
        *entry                        = (traffic_shaper_route_t) {.route = routingcontextSnapshot(route)};
        if (shaper->last_route != NULL)
            shaper->last_route->next = entry;
        else
            shaper->first_route = entry;
        shaper->last_route = entry;
    }
    trafficshaperNotify(shaper);
    if (! shaper->externally_paused)
    {
        traffic_shaper_preview_t preview = shaper->ops->preview(
            shaper->context,
            sbufGetLength(shaper->candidate != NULL ? shaper->candidate : bufferqueueFront(&shaper->queue)),
            true);
        if (preview.reject || ! trafficshaperSchedulePreview(shaper, preview))
        {
            trafficshaperClose(shaper);
            return kTrafficShaperConsumed;
        }
    }
    /* UDP adapters drop incoming packets while paused. A datagram backlog
     * therefore relies on bounded admission, not a producer hold that would
     * discard packets before this queue fills. External pressure still applies. */
    if (shaper->mode == kTrafficShaperStream && ! shaper->locally_paused)
    {
        shaper->locally_paused = true;
        if (! shaper->externally_paused)
            shaper->ops->pressure(shaper->context, true);
    }
    return kTrafficShaperRetained;
}

/* Move a FIFO prefix to a retained candidate. Reserve its worst-case ordinary
 * fallback plus splice wrapper before consuming any source bytes. Logical bytes
 * transfer between owners and are never counted twice. */
static bool trafficshaperPrepare(traffic_shaper_t *shaper, size_t bytes)
{
    assert(shaper->candidate == NULL);
    const sbuf_t *source = bufferqueueFront(&shaper->queue);
    assert(source != NULL && bytes <= sbufGetLength(source));
    if (bytes == sbufGetLength(source))
    {
        shaper->candidate = bufferqueuePopFront(&shaper->queue);
        return true;
    }
    assert(shaper->mode == kTrafficShaperStream && bytes != 0);
    if (! bufferqueueReserveExtra(&shaper->queue, 1))
        return false;
    buffer_pool_t    *pool    = lineGetBufferPool(shaper->line);
    uint16_t          padding = bufferpoolGetLargeBufferPadding(pool);
    buffer_pool_fit_t fit;
    if (! bufferpoolQueryBestFit(pool, bytes, padding, &fit))
        return false;
    sbuf_t              *destination = NULL;
    buffer_budget_cost_t extra       = {0, fit.allocation_charge};
    if (! trafficshaperReserve(shaper, extra, true))
        return false;
    if (sbufIsSplice(source))
    {
        // A checked-out empty wrapper already belongs to this retained turn.
        // Reserve its fixed geometry before checkout, alongside the ordinary
        // fallback allowance. Refused wrapper credit can use that fallback.
        const buffer_budget_cost_t wrapper = {0,
                                              sizeof(sbuf_t) + (size_t) bufferpoolGetSpliceBufferPadding(pool) +
                                                  bufferpoolGetSpliceBufferStorageSize(pool) +
                                                  kSbufAllocationAlignment};
        if (trafficshaperReserve(shaper, wrapper, false))
        {
            destination = bufferpoolGetSpliceBuffer(pool);
            if (destination == NULL)
                trafficshaperRelease(shaper, wrapper);
            else
            {
                assert(trafficshaperCost(shaper, destination).charge == wrapper.charge);
                extra.charge += wrapper.charge;
            }
        }
    }
    if (destination == NULL)
        destination = bufferpoolGetBestFit(pool, bytes, padding);
    buffer_budget_cost_t before       = trafficshaperCost(shaper, source);
    sbuf_t              *owned_source = bufferqueuePopFront(&shaper->queue);
    shaper->candidate                 = sbufMoveRangeTo(pool, owned_source, destination, bytes, bytes, padding);
    buffer_budget_cost_t after        = trafficshaperCost(shaper, owned_source);
    buffer_budget_cost_t output       = trafficshaperCost(shaper, shaper->candidate);
    assert(after.bytes + output.bytes == before.bytes && after.charge <= before.charge);
    assert(output.charge <= extra.charge);
    bufferqueuePushFront(&shaper->queue, owned_source);
    trafficshaperRelease(shaper,
                         (buffer_budget_cost_t) {0, extra.charge - output.charge + before.charge - after.charge});
    return true;
}

/* A prepared head may outlive its original grant if the commit had to wait. */
static bool trafficshaperPrepareCandidate(traffic_shaper_t *shaper, size_t bytes)
{
    if (shaper->candidate != NULL)
    {
        if (bytes == sbufGetLength(shaper->candidate))
            return true;
        assert(shaper->mode == kTrafficShaperStream && bytes != 0 && bytes < sbufGetLength(shaper->candidate));
        if (! bufferqueueReserveExtra(&shaper->queue, 1))
            return false;
        bufferqueuePushFront(&shaper->queue, shaper->candidate);
        shaper->candidate = NULL;
    }
    return trafficshaperPrepare(shaper, bytes);
}

sbuf_t *trafficshaperPopForFinish(traffic_shaper_t *shaper, size_t max_bytes)
{
    assert(shaper->stopped && shaper->mode == kTrafficShaperStream && max_bytes != 0);
    if (trafficshaperPending(shaper) == 0)
        return NULL;

    const sbuf_t *head = shaper->candidate != NULL ? shaper->candidate : bufferqueueFront(&shaper->queue);
    if (! trafficshaperPrepareCandidate(shaper, min(max_bytes, (size_t) sbufGetLength(head))))
    {
        LOGW("TrafficShaper: could not prepare final stream slice (worker=%u, pending_bytes=%zu)",
             (unsigned) lineGetWID(shaper->line),
             shaper->retained_cost.bytes);
        return NULL;
    }
    sbuf_t *buffer    = shaper->candidate;
    shaper->candidate = NULL;
    trafficshaperRelease(shaper, trafficshaperCost(shaper, buffer));
    trafficshaperNotify(shaper);
    return buffer;
}

void trafficshaperDrain(traffic_shaper_t *shaper)
{
    if (shaper->stopped || ! lineCanStartWork(shaper->line, shaper->owner))
        return;
    /* An earlier delivery can still carry a Pause or Finish in the FIFO.
     * This applies to the empty release turn as well as a queued write. */
    if (! tunnelDispatchCanStartBatch(shaper->line))
    {
        if (! shaper->externally_paused && ! trafficshaperSchedule(shaper, shaper->yield_ms))
            trafficshaperClose(shaper);
        return;
    }
    if (trafficshaperPending(shaper) == 0)
    {
        trafficshaperNotify(shaper);
        if (shaper->locally_paused)
        {
            shaper->locally_paused = false;
            if (! shaper->externally_paused)
                shaper->ops->pressure(shaper->context, false);
        }
        return;
    }
    if (shaper->externally_paused)
        return;

    const sbuf_t            *head    = shaper->candidate != NULL ? shaper->candidate : bufferqueueFront(&shaper->queue);
    size_t                   length  = sbufGetLength(head);
    traffic_shaper_preview_t preview = shaper->ops->preview(shaper->context, length, true);
    if (preview.reject)
    {
        trafficshaperClose(shaper);
        return;
    }
    size_t bytes = min(preview.bytes, length);
    if ((bytes == 0 && length != 0) || preview.retry_ms != 0 ||
        (shaper->mode == kTrafficShaperDatagram && bytes != length))
    {
        if (! trafficshaperSchedule(shaper, preview.retry_ms != 0 ? preview.retry_ms : 1))
            trafficshaperClose(shaper);
        return;
    }
    if (! trafficshaperPrepareCandidate(shaper, bytes))
    {
        trafficshaperClose(shaper);
        return;
    }
    bool remaining = bufferqueueGetEntryCount(&shaper->queue) != 0;
    /* Reserve the next asynchronous obligation before claiming a fair turn.
     * Its callback cannot execute within this owner-worker callback. */
    if ((remaining || shaper->locally_paused) && ! trafficshaperSchedule(shaper, shaper->yield_ms))
    {
        trafficshaperClose(shaper);
        return;
    }
    traffic_shaper_commit_t result = shaper->ops->commit(shaper->context, bytes, true, remaining);
    if (result == kTrafficShaperWait)
    {
        preview = shaper->ops->preview(shaper->context, bytes, true);
        if (preview.reject || ! trafficshaperSchedule(shaper, preview.retry_ms != 0 ? preview.retry_ms : 1))
            trafficshaperClose(shaper);
        return;
    }
    if (result == kTrafficShaperReject)
    {
        trafficshaperClose(shaper);
        return;
    }
    sbuf_t              *output = shaper->candidate;
    buffer_budget_cost_t cost   = trafficshaperCost(shaper, output);
    shaper->candidate           = NULL;
    traffic_shaper_route_t *route = trafficshaperTakeRoute(shaper);
    if (route != NULL)
        cost.charge += trafficshaperRouteCharge(&route->route);
    trafficshaperRelease(shaper, cost);
    /* A datagram direction has no local-pressure release tick. Publish its
     * empty FIFO now, after releasing costs and before reentrant delivery. */
    trafficshaperNotify(shaper);
    /* The provider has already rotated or removed any fair-turn ticket.
     * Its grant moves into forward, which owns any later settlement. */
    trafficshaperForward(shaper, output, result == kTrafficShaperForwardClose, route);
}

void trafficshaperSetExternalPause(traffic_shaper_t *shaper, bool paused)
{
    if (shaper->stopped)
        return;
    bool was_paused           = shaper->externally_paused;
    bool held                 = shaper->externally_paused || shaper->locally_paused;
    shaper->externally_paused = paused;
    trafficshaperNotify(shaper);
    if (paused)
    {
        if (! held)
            shaper->ops->pressure(shaper->context, true);
        return;
    }
    if (trafficshaperPending(shaper) != 0 || shaper->locally_paused)
    {
        if (! trafficshaperSchedule(shaper, shaper->yield_ms))
        {
            trafficshaperClose(shaper);
            return;
        }
    }
    if (was_paused && ! shaper->locally_paused)
        shaper->ops->pressure(shaper->context, false);
}
