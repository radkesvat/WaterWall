#include "traffic_shaper.h"

#include "loggers/internal_logger.h"
#include "splice_buffer.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"

/* There is one route per whole datagram, including a prepared head which
 * still awaits a grant. A split stream always uses the live line context.
 * This linked route FIFO was faster than an STC queue for bursts of 1 and
 * 128 packets in the benchmarks. See tests/benchmarks/README.md. */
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

static bool trafficshaperPaused(const traffic_shaper_t *shaper)
{
    return shaper->line->is_packet_line ? shaper->explicit_pause
                                        : tunnelConsumerPaused(shaper->owner, shaper->line, shaper->upstream);
}

static bool trafficshaperWaiting(const traffic_shaper_t *shaper)
{
    return ! shaper->line->is_packet_line && tunnelRetryPending(shaper->owner, shaper->line, shaper->upstream);
}

static bool trafficshaperOutputGone(const traffic_shaper_t *shaper)
{
    if (shaper->line->is_packet_line)
        return false;
    return shaper->mode == kTrafficShaperStream ? tunnelStreamReaderGone(shaper->owner, shaper->line, shaper->upstream)
                                                : tunnelOutputSealed(shaper->owner, shaper->line, shaper->upstream);
}

static void trafficshaperNotify(traffic_shaper_t *shaper)
{
    if (shaper->ops->state_changed != NULL)
        shaper->ops->state_changed(shaper->context,
                                   trafficshaperPending(shaper) != 0,
                                   shaper->stopped || trafficshaperPaused(shaper) || trafficshaperWaiting(shaper) ||
                                       trafficshaperOutputGone(shaper));
}

static void trafficshaperDrainAdmitted(void *userdata);

void trafficshaperWritable(traffic_shaper_t *shaper)
{
    // A parked writer yielded its fair turn. Rejoin before checking credit.
    trafficshaperNotify(shaper);
    trafficshaperDrainAdmitted(shaper);
}

static void trafficshaperContinue(void *userdata)
{
    traffic_shaper_t *shaper = userdata;
    if (shaper->line->is_packet_line)
    {
        if (tunnelDispatchAdmitCallback(shaper->line, shaper->owner))
            trafficshaperDrainAdmitted(shaper);
        return;
    }
    tunnelCancelNotify(shaper->owner, shaper->line, shaper->upstream, kNotifyPressure);
    // A final slice can prompt a synchronous reply. Keep the owner protected
    // through the subsequent gate check and release of its own input.
    tunnelRunDrain(&shaper->pacing, trafficshaperDrainAdmitted, shaper);
}

void trafficshaperTimerCallback(wtimer_t *timer)
{
    traffic_shaper_t *shaper = weventGetUserdata(timer);
    assert(shaper != NULL && shaper->timer == timer && lineIsAlive(shaper->line));
    shaper->timer = NULL;
    trafficshaperContinue(shaper);
}

static void trafficshaperCancelPacing(traffic_shaper_t *shaper)
{
    if (! shaper->line->is_packet_line)
        tunnelCancelNotify(shaper->owner, shaper->line, shaper->upstream, kNotifyPressure);
    wtimerDeleteAndClear(&shaper->timer);
    if (wloopDeferPending(&shaper->continuation))
        discard wloopDeferCancel(getWorkerLoop(lineGetWID(shaper->line)), &shaper->continuation);
    tunnelCancelDrain(&shaper->pacing);
}

/* Reader loss and a shared ticket's pressure change can arrive together.
 * Visit each affected direction once. The first drain can close the line. */
void trafficshaperProgress(traffic_shaper_t *upload, traffic_shaper_t *download)
{
    tunnel_t      *owner  = upload->owner;
    line_t        *line   = upload->line;
    const unsigned events = kNotifyPressure | kNotifyOutputSealed | kNotifyReaderGone;
    if (tunnelNotified(owner, line, true, events))
    {
        trafficshaperCancelPacing(upload);
        trafficshaperDrainAdmitted(upload);
        if (! lineCanStartWork(line, owner))
            return;
    }
    if (tunnelNotified(owner, line, false, events))
    {
        trafficshaperCancelPacing(download);
        trafficshaperDrainAdmitted(download);
    }
}

bool trafficshaperSchedule(traffic_shaper_t *shaper, uint32_t delay_ms)
{
    if (shaper->stopped)
        return false;
    if (trafficshaperWaiting(shaper) || wloopDeferPending(&shaper->continuation))
        return true;
    if (! shaper->line->is_packet_line)
    {
        if (! tunnelRetainDrain(shaper->owner, shaper->line, &shaper->pacing))
            return false;
        // Relinquish a shared fair turn promptly when the consumer pauses.
        if (shaper->ops->state_changed && ! tunnelNotifyPressure(shaper->owner, shaper->line, shaper->upstream, false))
            return false;
    }
    if (delay_ms != 0)
    {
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
    if (shaper->timer != NULL)
    {
        weventSetUserData(shaper->timer, NULL);
        wtimerDelete(shaper->timer);
        shaper->timer = NULL;
    }
    return wloopDefer(getWorkerLoop(lineGetWID(shaper->line)), &shaper->continuation, trafficshaperContinue, shaper);
}

void trafficshaperInit(traffic_shaper_t *shaper, line_t *line, tunnel_t *owner, bool upstream, buffer_budget_t *budget,
                       const traffic_shaper_ops_t *ops, void *context, traffic_shaper_mode_t mode, uint32_t yield_ms,
                       bool allocation_charge)
{
    assert(owner != NULL && line != NULL && budget != NULL && ops != NULL && ops->preview != NULL &&
           ops->commit != NULL && ops->forward != NULL && ops->close != NULL);
    *shaper = (traffic_shaper_t) {.budget            = budget,
                                  .ops               = ops,
                                  .context           = context,
                                  .line              = line,
                                  .owner             = owner,
                                  .upstream          = upstream,
                                  .yield_ms          = yield_ms,
                                  .mode              = mode,
                                  .allocation_charge = allocation_charge};
    bufferqueueInitEmpty(&shaper->queue);
}

static void trafficshaperCancelOutput(traffic_shaper_t *shaper)
{
    trafficshaperCancelPacing(shaper);
    if (! shaper->line->is_packet_line)
    {
        tunnelCancelRetry(shaper->owner, shaper->line, shaper->upstream);
        tunnelCancelNotify(shaper->owner, shaper->line, shaper->upstream, kNotifyOutputSealed | kNotifyReaderGone);
    }
}

void trafficshaperQuiesce(traffic_shaper_t *shaper)
{
    shaper->stopped = true;
    trafficshaperCancelOutput(shaper);
    trafficshaperNotify(shaper);
}

void trafficshaperDiscardPending(traffic_shaper_t *shaper)
{
    assert(shaper->stopped || trafficshaperOutputGone(shaper));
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
    /* A normal flow or admitted wake protects this slot. A packet timer
     * operates on the persistent worker line and needs a boundary around
     * temporary route installation, even without an active traversal. */
    tunnel_t *owner = shaper->owner;
    wloop_t  *loop  = getCurrentWorker()->loop;
    wloopEnterOperation();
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

static bool trafficshaperNormalStream(const traffic_shaper_t *shaper)
{
    return shaper->mode == kTrafficShaperStream && ! shaper->line->is_packet_line;
}

/* Only the shared worker packet line uses explicit signals. */
static void trafficshaperAdvertise(traffic_shaper_t *shaper, bool paused)
{
    assert(shaper->line->is_packet_line);
    if (shaper->upstream)
        (paused ? tunnelPacketPrevDownstreamPause : tunnelPacketPrevDownstreamResume)(shaper->owner, shaper->line);
    else
        (paused ? tunnelPacketNextUpstreamPause : tunnelPacketNextUpstreamResume)(shaper->owner, shaper->line);
}

/* A reader can leave while Finish is parked behind a write in the other
 * direction, well before a refill. Streams can still hold the producer
 * at the last handoff gate. Datagrams can tie up the account's fair turn. */
static traffic_shaper_submit_t trafficshaperWatchOutput(traffic_shaper_t *shaper)
{
    const bool stream = shaper->mode == kTrafficShaperStream;
    const bool watching = stream ? tunnelNotifyReaderGone(shaper->owner, shaper->line, shaper->upstream, false)
                                 : tunnelNotifyOutputSealed(shaper->owner, shaper->line, shaper->upstream, false);
    if (! watching)
    {
        trafficshaperClose(shaper);
        return kTrafficShaperConsumed;
    }
    if (stream)
        tunnelHoldInput(shaper->owner, shaper->line, shaper->upstream);
    return kTrafficShaperRetained;
}

static void trafficshaperReleaseStream(traffic_shaper_t *shaper)
{
    tunnelCancelNotify(shaper->owner, shaper->line, shaper->upstream, kNotifyReaderGone);
    tunnelReleaseInput(shaper->owner, shaper->line, shaper->upstream);
}

/* Check the private handoff only. A receiver can block a final release
 * too, even if the transfer consumed the last retained byte. */
static tunnel_progress_t trafficshaperCheckWriter(traffic_shaper_t *shaper)
{
    const tunnel_progress_t progress = tunnelWrite(shaper->owner, shaper->line, shaper->upstream);
    if (progress == kTunnelFlowWaiting)
    {
        // A new datagram can arrive before an earlier credit timer fires.
        trafficshaperCancelPacing(shaper);
        trafficshaperNotify(shaper);
    }
    else if (progress == kTunnelFlowStopped && ! tunnelOutputSealed(shaper->owner, shaper->line, shaper->upstream))
        trafficshaperClose(shaper);
    return progress;
}

static void trafficshaperFinishHandoff(traffic_shaper_t *shaper)
{
    tunnel_t *owner = shaper->owner;
    line_t   *line  = shaper->line;
    bool      up    = shaper->upstream;
    if (line->aborting)
        return;
    // A replayed immediate grant can reblock the consumer while the
    // preceding release is still pending. Renew the same hold in that case.
    if (tunnelNeighborPayloadBlocked(owner, line, up))
    {
        if (trafficshaperCheckWriter(shaper) == kTunnelFlowWaiting && ! tunnelInputHeld(owner, line, up))
            discard trafficshaperWatchOutput(shaper);
        return;
    }
    // Open the input for replay. Consumer pressure can still hold the
    // producer independently of this receiver's local queue.
    if (tunnelInputHeld(owner, line, up))
        trafficshaperReleaseStream(shaper);
}

traffic_shaper_submit_t trafficshaperSubmit(traffic_shaper_t *shaper, sbuf_t *buffer)
{
    if (shaper->stopped)
        return kTrafficShaperRefused;
    if (trafficshaperOutputGone(shaper))
    {
        lineReuseBuffer(shaper->line, buffer);
        return kTrafficShaperConsumed;
    }
    /* Every retained normal-stream delivery holds this input until its
     * last handoff. A failed grant can split that single logical input into
     * several physical pieces. Packets and datagrams can queue many inputs. */
    const bool stream = trafficshaperNormalStream(shaper);
    assert(! stream ||
           (trafficshaperPending(shaper) == 0 && ! tunnelInputHeld(shaper->owner, shaper->line, shaper->upstream)));
    const size_t length = sbufGetLength(buffer);
    if (! trafficshaperPaused(shaper) && ! trafficshaperWaiting(shaper) && ! shaper->packet_hold &&
        trafficshaperPending(shaper) == 0)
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
            const bool replay = stream && tunnelInputReleasing(shaper->owner, shaper->line, shaper->upstream);
            traffic_shaper_commit_t result = shaper->ops->commit(shaper->context, length, false, false);
            if (result == kTrafficShaperForward || result == kTrafficShaperForwardClose)
            {
                trafficshaperForward(shaper, buffer, result == kTrafficShaperForwardClose, NULL);
                if (replay && result == kTrafficShaperForward)
                    trafficshaperFinishHandoff(shaper);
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
    // Refusal leaves an existing FIFO under its current timer or writer.
    // Acting on a transient hold here could withdraw its fair turn without
    // arranging a retry. The reservation itself is transactional.
    if (! trafficshaperReserve(shaper, cost, true))
        return kTrafficShaperRefused;
    if (! bufferqueueTryPushBack(&shaper->queue, &buffer))
    {
        trafficshaperRelease(shaper, cost);
        trafficshaperRefused(shaper, cost, "queue metadata capacity refused");
        // A successful first reservation may have created a ticket.
        if (trafficshaperPending(shaper) == 0)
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
    if (! shaper->line->is_packet_line && trafficshaperCheckWriter(shaper) == kTunnelFlowStopped)
        return kTrafficShaperConsumed;
    const bool waiting = trafficshaperWaiting(shaper);
    if (! waiting)
        trafficshaperNotify(shaper);
    if (! waiting && ! trafficshaperPaused(shaper))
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
    if (! shaper->line->is_packet_line)
        return trafficshaperWatchOutput(shaper);
    if (shaper->mode == kTrafficShaperStream && ! shaper->packet_hold)
    {
        shaper->packet_hold = true;
        if (! shaper->explicit_pause)
            trafficshaperAdvertise(shaper, true);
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

static void trafficshaperDrainAdmitted(void *userdata)
{
    traffic_shaper_t *shaper = userdata;
    if (shaper->stopped)
        return;
    if (trafficshaperOutputGone(shaper))
    {
        // A timer or a writable turn can beat the close notification.
        // Discard only private output. Submitted grants still settle in WW.
        trafficshaperCancelOutput(shaper);
        trafficshaperDiscardPending(shaper);
        if (shaper->mode == kTrafficShaperStream)
            trafficshaperReleaseStream(shaper);
        return;
    }
    // Packet delivery still uses the explicit packet Resume handler.
    if (shaper->explicit_pause && trafficshaperPending(shaper))
        return;
    if (shaper->line->is_packet_line)
    {
        if (! tunnelDispatchCanStartBatch(shaper->line))
        {
            if (! shaper->explicit_pause && ! trafficshaperSchedule(shaper, shaper->yield_ms))
                trafficshaperClose(shaper);
            return;
        }
    }
    else if (trafficshaperCheckWriter(shaper) != kTunnelFlowProceed)
        return;
    if (trafficshaperPending(shaper) == 0)
    {
        if (shaper->packet_hold)
        {
            shaper->packet_hold = false;
            if (! shaper->explicit_pause)
                trafficshaperAdvertise(shaper, false);
        }
        else if (trafficshaperNormalStream(shaper))
            trafficshaperReleaseStream(shaper);
        return;
    }
    const sbuf_t            *head    = shaper->candidate != NULL ? shaper->candidate : bufferqueueFront(&shaper->queue);
    size_t                   length  = sbufGetLength(head);
    traffic_shaper_preview_t preview = shaper->ops->preview(shaper->context, length, true);
    if (preview.reject)
    {
        trafficshaperClose(shaper);
        return;
    }
    size_t bytes = min(preview.bytes, length);
    if (! shaper->line->is_packet_line && shaper->mode == kTrafficShaperStream)
        bytes = MIN_SIZE(bytes, kTunnelPayloadHandoffBytes);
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
    if ((remaining || shaper->packet_hold) && ! trafficshaperSchedule(shaper, shaper->yield_ms))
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
    if (! remaining && shaper->mode == kTrafficShaperDatagram && ! shaper->line->is_packet_line)
        tunnelCancelNotify(shaper->owner, shaper->line, shaper->upstream, kNotifyOutputSealed);
    /* Publish an empty FIFO after releasing costs and before delivery. */
    trafficshaperNotify(shaper);
    /* The provider has already rotated or removed any fair-turn ticket.
     * Its grant moves into forward, which owns any later settlement. */
    const bool final_stream = ! remaining && trafficshaperNormalStream(shaper) && result == kTrafficShaperForward;
    trafficshaperForward(shaper, output, result == kTrafficShaperForwardClose, route);
    if (final_stream)
        trafficshaperFinishHandoff(shaper);
}

void trafficshaperSetExternalPause(traffic_shaper_t *shaper, bool paused)
{
    if (shaper->stopped)
        return;
    assert(shaper->line->is_packet_line);
    const bool changed = shaper->explicit_pause != paused;
    if (changed)
        shaper->explicit_pause = paused;
    trafficshaperNotify(shaper);
    // Packet Resume can bring a pending rate timer forward.
    if (! paused && (trafficshaperPending(shaper) || shaper->packet_hold) && ! trafficshaperOutputGone(shaper) &&
        ! trafficshaperSchedule(shaper, shaper->yield_ms))
    {
        trafficshaperClose(shaper);
        return;
    }
    if (changed && ! shaper->packet_hold)
        trafficshaperAdvertise(shaper, paused);
}
