#include "traffic_shaper.h"

#include "loggers/internal_logger.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"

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

static bool trafficshaperReserveRecord(traffic_shaper_t *shaper, buffer_budget_cost_t cost)
{
    if (! bufferbudgetTryAcquire(shaper->budget, cost))
    {
        const buffer_budget_cost_t used   = bufferbudgetGetUsage(shaper->budget);
        const buffer_budget_cost_t limits = bufferbudgetGetLimits(shaper->budget);
        trafficshaperRefused(shaper,
                             cost,
                             cost.bytes > limits.bytes - used.bytes ? "local byte budget exceeded"
                                                                    : "local charge budget exceeded");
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
    if (shaper->budget)
        bufferbudgetRelease(shaper->budget, cost);
    if (shaper->ops->release != NULL && ! trafficshaperCostEmpty(cost))
        shaper->ops->release(shaper->context, cost);
}

size_t trafficshaperPending(const traffic_shaper_t *shaper)
{
    if (shaper->budget)
        return bufferqueueGetEntryCount(&shaper->queue);
    return tunnelInputHasItem(shaper->owner, shaper->line, shaper->upstream);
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
                                   shaper->retained_cost.charge != 0,
                                   shaper->stopped || trafficshaperPaused(shaper) || trafficshaperWaiting(shaper) ||
                                       trafficshaperOutputGone(shaper));
}

static void trafficshaperDrainAdmitted(traffic_shaper_t *shaper);

void trafficshaperWritable(traffic_shaper_t *shaper)
{
    // A parked writer yielded its fair turn. Rejoin before checking credit.
    trafficshaperNotify(shaper);
    trafficshaperDrainAdmitted(shaper);
}

static void trafficshaperContinue(void *userdata)
{
    traffic_shaper_t *shaper = userdata;
    tunnelCancelNotify(shaper->owner, shaper->line, shaper->upstream, kNotifyPressure);
    trafficshaperDrainAdmitted(shaper);
}

static void trafficshaperContinuePacket(void *userdata)
{
    traffic_shaper_t *shaper = userdata;
    if (tunnelDispatchAdmitCallback(shaper->line, shaper->owner))
        trafficshaperDrainAdmitted(shaper);
}

static void trafficshaperPacketTimer(wtimer_t *timer)
{
    traffic_shaper_t *shaper = weventGetUserdata(timer);
    assert(shaper->packet.timer == timer && shaper->line->is_packet_line);
    shaper->packet.timer = NULL;
    trafficshaperContinuePacket(shaper);
}

static void trafficshaperCancelPacing(traffic_shaper_t *shaper)
{
    if (shaper->line->is_packet_line)
    {
        wtimerDeleteAndClear(&shaper->packet.timer);
        if (wloopDeferPending(&shaper->packet.continuation))
            discard wloopDeferCancel(getWorkerLoop(lineGetWID(shaper->line)), &shaper->packet.continuation);
        return;
    }
    tunnelCancelNotify(shaper->owner, shaper->line, shaper->upstream, kNotifyPressure);
    tunnelWakeCancel(&shaper->pacing);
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

/* Worker packet lines outlive individual flows and use their own pacing. */
static bool trafficshaperSchedulePacket(traffic_shaper_t *shaper, uint32_t delay_ms)
{
    if (wloopDeferPending(&shaper->packet.continuation))
        return true;
    wloop_t *loop = getWorkerLoop(lineGetWID(shaper->line));
    if (! delay_ms)
    {
        wtimerDeleteAndClear(&shaper->packet.timer);
        return wloopDefer(loop, &shaper->packet.continuation, trafficshaperContinuePacket, shaper);
    }
    if (shaper->packet.timer)
        return wtimerReset(shaper->packet.timer, delay_ms);
    shaper->packet.timer = wtimerAdd(loop, trafficshaperPacketTimer, delay_ms, 1);
    if (! shaper->packet.timer)
        return false;
    weventSetUserData(shaper->packet.timer, shaper);
    return true;
}

static bool trafficshaperScheduleNormal(traffic_shaper_t *shaper, uint32_t delay_ms)
{
    tunnel_wake_t *wake = &shaper->pacing;
    if (trafficshaperWaiting(shaper) || (tunnelWakePending(wake) && ! tunnelWakeIsTimer(wake)))
        return true;
    // Relinquish a shared fair turn promptly when the consumer pauses.
    if (shaper->ops->state_changed && ! tunnelNotifyPressure(shaper->owner, shaper->line, shaper->upstream, false))
        return false;
    if (! delay_ms)
    {
        tunnelWakeCancel(wake);
        return tunnelDefer(shaper->owner, shaper->line, wake, kTunnelWakeDrain, trafficshaperContinue, shaper);
    }
    if (tunnelWakePending(wake))
        return tunnelTimerReset(wake, delay_ms);
    return tunnelTimerArm(
        shaper->owner, shaper->line, wake, delay_ms, false, kTunnelWakeDrain, trafficshaperContinue, shaper);
}

bool trafficshaperSchedule(traffic_shaper_t *shaper, uint32_t delay_ms)
{
    if (shaper->stopped)
        return false;
    const bool armed = shaper->line->is_packet_line ? trafficshaperSchedulePacket(shaper, delay_ms)
                                                    : trafficshaperScheduleNormal(shaper, delay_ms);
    if (! armed && delay_ms)
        LOGW("TrafficShaper: pacing timer refused (worker=%u, delay_ms=%u, queued_items=%zu)",
             (unsigned) lineGetWID(shaper->line),
             delay_ms,
             trafficshaperPending(shaper));
    return armed;
}

void trafficshaperInit(traffic_shaper_t *shaper, line_t *line, tunnel_t *owner, bool upstream, buffer_budget_t *budget,
                       const traffic_shaper_ops_t *ops, void *context, traffic_shaper_mode_t mode, uint32_t yield_ms,
                       bool allocation_charge)
{
    assert(owner != NULL && line != NULL && ops != NULL && ops->preview != NULL && ops->commit != NULL &&
           ops->forward != NULL && ops->close != NULL);
    assert((budget == NULL) == (mode == kTrafficShaperStream && ! line->is_packet_line));
    *shaper = (traffic_shaper_t) {.budget            = budget,
                                  .ops               = ops,
                                  .context           = context,
                                  .line              = line,
                                  .owner             = owner,
                                  .upstream          = upstream,
                                  .yield_ms          = yield_ms,
                                  .mode              = mode,
                                  .allocation_charge = allocation_charge};
    if (budget)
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

static void trafficshaperDiscardPending(traffic_shaper_t *shaper)
{
    assert(shaper->stopped || trafficshaperOutputGone(shaper));
    if (shaper->budget)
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

static void trafficshaperForward(traffic_shaper_t *shaper, sbuf_t *buffer, bool close_after)
{
    const traffic_shaper_ops_t *ops     = shaper->ops;
    void                       *context = shaper->context;
    line_t                     *line    = shaper->line;
    if (! close_after && ! line->is_packet_line)
    {
        ops->forward(context, buffer);
        return;
    }
    // A packet timer can forward outside a traversal. Keep the forward
    // and any quota-triggered close inside one operation.
    tunnel_t *owner = shaper->owner;
    wloop_t  *loop  = getCurrentWorker()->loop;
    wloopEnterOperation();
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

/* A paced stream has one visible delivery. WW owns and charges its
 * cursor. A managed user also reserves the retained allocation against
 * synchronized user and client limits and gets a fair-turn ticket. */
static bool trafficshaperReserveUser(traffic_shaper_t *shaper, input_t *input)
{
    if (! shaper->ops->reserve || ! inputHasItem(input))
        return true;
    if (! streamSettle(inputStream(input), SIZE_MAX))
        return false;
    const buffer_budget_cost_t cost = {inputLength(input), inputAllocationCharge(input)};
    if (! shaper->retained_cost.charge)
    {
        if (! shaper->ops->reserve(shaper->context, cost))
            return false;
        shaper->retained_cost = cost;
    }
    else
    {
        // Compaction can return a smaller allocation without moving the cursor.
        assert(cost.bytes == shaper->retained_cost.bytes && cost.charge <= shaper->retained_cost.charge);
        if (cost.charge < shaper->retained_cost.charge)
            trafficshaperRelease(shaper, (buffer_budget_cost_t) {0, shaper->retained_cost.charge - cost.charge});
    }
    trafficshaperNotify(shaper);
    return true;
}

/* A reader can leave while Finish is parked behind an opposite write,
 * well before the next refill. Watch even with only the final handoff left. */
static input_result_t trafficshaperBlockStream(traffic_shaper_t *shaper, input_t *input, bool wait_for_credit)
{
    if (! trafficshaperReserveUser(shaper, input))
        goto fail;
    if (wait_for_credit)
    {
        // Joining a fair-turn queue or losing shared credit changes the delay.
        traffic_shaper_preview_t next = shaper->ops->preview(shaper->context, inputLength(input), true);
        if (next.reject || ! trafficshaperSchedulePreview(shaper, next))
            goto fail;
    }
    if (tunnelNotifyReaderGone(shaper->owner, shaper->line, shaper->upstream, false))
        return kInputBlocked;
fail:
    trafficshaperClose(shaper);
    return kInputReady;
}

/* The final piece can be a short suffix of an oversized inline batch.
 * Require WW to compact it before passing it on to another receiver. */
static bool trafficshaperNeedsRange(const input_t *input, size_t bytes)
{
    return bytes && (bytes < inputLength(input) || inputCharge(input) > 2U * kTunnelPayloadHandoffBytes);
}

static sbuf_t *trafficshaperTake(traffic_shaper_t *shaper, input_t *input, size_t bytes)
{
    const bool whole = bytes == inputLength(input);
    sbuf_t    *buffer =
        trafficshaperNeedsRange(input, bytes) ? streamTakeBytes(inputStream(input), bytes) : inputTake(input);
    if (buffer && shaper->retained_cost.charge)
    {
        trafficshaperRelease(shaper, (buffer_budget_cost_t) {bytes, whole ? shaper->retained_cost.charge : 0});
        trafficshaperNotify(shaper);
    }
    return buffer;
}

static void discardStreamInput(traffic_shaper_t *shaper, input_t *input)
{
    if (inputHasItem(input))
        inputDrop(input);
    trafficshaperDiscardPending(shaper);
}

input_result_t trafficshaperWriteStream(traffic_shaper_t *shaper, input_t *input)
{
    assert(trafficshaperNormalStream(shaper) && inputStream(input));
    tunnel_t *owner = shaper->owner;
    line_t   *line  = shaper->line;
    bool      up    = shaper->upstream;
    if (trafficshaperOutputGone(shaper))
    {
        trafficshaperCancelOutput(shaper);
        discardStreamInput(shaper, input);
        return kInputReady;
    }
    if (shaper->stopped)
    {
        trafficshaperClose(shaper);
        return kInputReady;
    }

    if (inputHasItem(input))
    {
        const tunnel_progress_t permission = trafficshaperCheckWriter(shaper);
        if (permission == kTunnelFlowWaiting)
            return trafficshaperBlockStream(shaper, input, false);
        if (permission == kTunnelFlowStopped)
            return kInputReady;

        const bool               queued  = inputIsRetry(input);
        const size_t             length  = inputLength(input);
        traffic_shaper_preview_t preview = shaper->ops->preview(shaper->context, length, queued);
        if (preview.reject)
        {
            trafficshaperClose(shaper);
            return kInputReady;
        }
        const size_t bytes = min(min(preview.bytes, length), (size_t) kTunnelPayloadHandoffBytes);
        // A managed partial write must first join the user's fair-turn queue.
        if (preview.retry_ms || (! bytes && length) || (! queued && shaper->ops->reserve && bytes < length))
            return trafficshaperBlockStream(shaper, input, true);

        const bool remaining = bytes < length;
        // Reserve any extraction and pacing wake before spending shared credit.
        if (trafficshaperNeedsRange(input, bytes) && ! streamReserveTake(inputStream(input), bytes))
            return kInputReady;
        if (remaining && ! trafficshaperSchedule(shaper, shaper->yield_ms))
        {
            trafficshaperClose(shaper);
            return kInputReady;
        }
        traffic_shaper_commit_t result = shaper->ops->commit(shaper->context, bytes, queued, remaining);
        if (result == kTrafficShaperWait)
        {
            streamCancelTake(inputStream(input));
            return trafficshaperBlockStream(shaper, input, true);
        }
        if (result == kTrafficShaperReject)
        {
            trafficshaperClose(shaper);
            return kInputReady;
        }
        // A matching reserved take cannot fail. An empty delivery still
        // transfers one real item, with a zero-byte grant.
        sbuf_t *output = trafficshaperTake(shaper, input, bytes);
        assert(output);
        trafficshaperForward(shaper, output, result == kTrafficShaperForwardClose);
        if (result == kTrafficShaperForwardClose || line->aborting)
            return kInputReady;
        if (remaining)
            return trafficshaperBlockStream(shaper, input, false);
    }

    // Capacity can park the final piece without propagating pressure.
    // Retry this check with an empty view, never the submitted grant.
    if (tunnelNeighborPayloadBlocked(owner, line, up))
    {
        const tunnel_progress_t permission = trafficshaperCheckWriter(shaper);
        if (permission == kTunnelFlowWaiting)
            return trafficshaperBlockStream(shaper, input, false);
        if (permission == kTunnelFlowStopped)
            return kInputReady;
    }
    tunnelCancelNotify(owner, line, up, kNotifyReaderGone);
    return kInputReady;
}

void trafficshaperStartFinish(traffic_shaper_t *output, traffic_shaper_t *replies)
{
    assert(trafficshaperNormalStream(output) && trafficshaperNormalStream(replies));
    trafficshaperQuiesce(output);
    trafficshaperQuiesce(replies);
    discardStreamInput(replies, tunnelInput(replies->owner, replies->line, replies->upstream));
    // Finish can overtake the reader-loss wake while a relay is still
    // attached. Discard its obsolete suffix before creating a final grant.
    if (trafficshaperOutputGone(output))
        discardStreamInput(output, tunnelInput(output->owner, output->line, output->upstream));
}

sbuf_t *trafficshaperTakeForFinish(traffic_shaper_t *shaper, input_t *input, size_t max_bytes)
{
    assert(shaper->stopped && trafficshaperNormalStream(shaper) && max_bytes);
    return trafficshaperTake(shaper, input, min(max_bytes, inputLength(input)));
}

traffic_shaper_submit_t trafficshaperSubmitRecord(traffic_shaper_t *shaper, sbuf_t *buffer)
{
    assert(! trafficshaperNormalStream(shaper));
    if (shaper->stopped)
        return kTrafficShaperRefused;
    if (trafficshaperOutputGone(shaper))
    {
        lineReuseBuffer(shaper->line, buffer);
        return kTrafficShaperConsumed;
    }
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
            traffic_shaper_commit_t result = shaper->ops->commit(shaper->context, length, false, false);
            if (result == kTrafficShaperForward || result == kTrafficShaperForwardClose)
            {
                trafficshaperForward(shaper, buffer, result == kTrafficShaperForwardClose);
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

    const buffer_budget_cost_t cost = trafficshaperCost(shaper, buffer);
    // Refusal leaves an existing FIFO under its current timer or writer.
    // Acting on a transient hold here could withdraw its fair turn without
    // arranging a retry. The reservation itself is transactional.
    if (! trafficshaperReserveRecord(shaper, cost))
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
    if (! shaper->line->is_packet_line && trafficshaperCheckWriter(shaper) == kTunnelFlowStopped)
        return kTrafficShaperConsumed;
    const bool waiting = trafficshaperWaiting(shaper);
    if (! waiting)
        trafficshaperNotify(shaper);
    if (! waiting && ! trafficshaperPaused(shaper))
    {
        traffic_shaper_preview_t preview =
            shaper->ops->preview(shaper->context, sbufGetLength(bufferqueueFront(&shaper->queue)), true);
        if (preview.reject || ! trafficshaperSchedulePreview(shaper, preview))
        {
            trafficshaperClose(shaper);
            return kTrafficShaperConsumed;
        }
    }
    /* UDP adapters drop incoming packets while paused. A datagram backlog
     * therefore relies on bounded admission, not a producer hold that would
     * discard packets before this queue fills. External pressure still applies. */
    if (! shaper->line->is_packet_line &&
        ! tunnelNotifyOutputSealed(shaper->owner, shaper->line, shaper->upstream, false))
    {
        trafficshaperClose(shaper);
        return kTrafficShaperConsumed;
    }
    if (shaper->mode == kTrafficShaperStream && ! shaper->packet_hold)
    {
        shaper->packet_hold = true;
        if (! shaper->explicit_pause)
            trafficshaperAdvertise(shaper, true);
    }
    return kTrafficShaperRetained;
}

static void trafficshaperDrainAdmitted(traffic_shaper_t *shaper)
{
    if (shaper->stopped)
        return;
    if (trafficshaperNormalStream(shaper))
    {
        tunnelResumeInput(shaper->owner, shaper->line, shaper->upstream);
        return;
    }
    if (trafficshaperOutputGone(shaper))
    {
        // A timer or a writable turn can beat the close notification.
        // Discard only private output. Submitted grants still settle in WW.
        trafficshaperCancelOutput(shaper);
        trafficshaperDiscardPending(shaper);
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
        return;
    }
    const sbuf_t            *head    = bufferqueueFront(&shaper->queue);
    size_t                   length  = sbufGetLength(head);
    traffic_shaper_preview_t preview = shaper->ops->preview(shaper->context, length, true);
    if (preview.reject)
    {
        trafficshaperClose(shaper);
        return;
    }
    if (preview.bytes < length || preview.retry_ms != 0)
    {
        if (! trafficshaperSchedule(shaper, preview.retry_ms != 0 ? preview.retry_ms : 1))
            trafficshaperClose(shaper);
        return;
    }
    bool remaining = bufferqueueGetEntryCount(&shaper->queue) > 1;
    /* Reserve the next asynchronous obligation before claiming a fair turn.
     * Its callback cannot execute within this owner-worker callback. */
    if ((remaining || shaper->packet_hold) && ! trafficshaperSchedule(shaper, shaper->yield_ms))
    {
        trafficshaperClose(shaper);
        return;
    }
    traffic_shaper_commit_t result = shaper->ops->commit(shaper->context, length, true, remaining);
    if (result == kTrafficShaperWait)
    {
        preview = shaper->ops->preview(shaper->context, length, true);
        if (preview.reject || ! trafficshaperSchedule(shaper, preview.retry_ms != 0 ? preview.retry_ms : 1))
            trafficshaperClose(shaper);
        return;
    }
    if (result == kTrafficShaperReject)
    {
        trafficshaperClose(shaper);
        return;
    }
    sbuf_t *output = bufferqueuePopFront(&shaper->queue);
    trafficshaperRelease(shaper, trafficshaperCost(shaper, output));
    if (! remaining && shaper->mode == kTrafficShaperDatagram && ! shaper->line->is_packet_line)
        tunnelCancelNotify(shaper->owner, shaper->line, shaper->upstream, kNotifyOutputSealed);
    /* Publish an empty FIFO after releasing costs and before delivery. */
    trafficshaperNotify(shaper);
    /* The provider has already rotated or removed any fair-turn ticket.
     * Its grant moves into forward, which owns any later settlement. */
    trafficshaperForward(shaper, output, result == kTrafficShaperForwardClose);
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
