#include "loggers/network_logger.h"
#include "structure.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

static void usercontrollerLogOversize(const usercontroller_direction_t *direction, log_rate_limiter_report_t report)
{
    if (report.should_log)
        LOGW("UserController: dropping datagrams: payload policy limit exceeded "
             "(direction=%s, drops=%llu, total_drops=%llu, last_packet_bytes=%zu, policy_limit_bytes=65535)",
             direction->upstream ? "upstream" : "downstream",
             (unsigned long long) report.events,
             (unsigned long long) report.total,
             direction->last_oversize_bytes);
}

static usercontroller_lstate_t *usercontrollerBandwidthLineState(usercontroller_direction_t *direction)
{
    return usercontrollerGetLineState(direction->tunnel, direction->line);
}

static user_bandwidth_direction_t usercontrollerBandwidthUserDirection(usercontroller_direction_t *direction)
{
    const usercontroller_lstate_t *ls = usercontrollerBandwidthLineState(direction);
    return direction->upstream != ls->started_from_next ? kUserBandwidthUpload : kUserBandwidthDownload;
}

static bool usercontrollerBandwidthStopping(usercontroller_direction_t *direction)
{
    const usercontroller_tstate_t *ts = tunnelGetState(direction->tunnel);
    return atomicLoadExplicit(&ts->shaping_stopping, memory_order_acquire) ||
           (ts->worker_states != NULL && ts->worker_states[lineGetWID(direction->line)].quiesced);
}

// Even a worker packet path using stream pressure must earn one whole
// record. A byte grant could split the packet or stall at the stream quantum.
static bool usercontrollerWholeRecord(const usercontroller_direction_t *direction)
{
    return direction->line->is_packet_line || direction->shaper.mode == kTrafficShaperDatagram;
}

static traffic_shaper_preview_t usercontrollerBandwidthPreview(void *context, size_t requested, bool queued)
{
    usercontroller_direction_t *direction = context;
    usercontroller_tstate_t    *ts        = tunnelGetState(direction->tunnel);
    usercontroller_lstate_t    *ls        = usercontrollerBandwidthLineState(direction);
    if (usercontrollerBandwidthStopping(direction))
        return (traffic_shaper_preview_t) {.reject = true};
    const user_bandwidth_result_t result =
        authenticationclientUserBandwidthPreview(ts->auth_client_tunnel,
                                                 &ls->handle,
                                                 usercontrollerBandwidthUserDirection(direction),
                                                 queued ? direction->ticket : 0,
                                                 requested,
                                                 usercontrollerWholeRecord(direction));
    return (traffic_shaper_preview_t) {
        .bytes = (size_t) min(result.grant, (uint64_t) SIZE_MAX),
        .retry_ms =
            result.decision == kUserDeliveryWait ? (uint32_t) max(UINT64_C(1), min(result.retry_ms, UINT64_C(100))) : 0,
        .reject = result.decision == kUserDeliveryReject};
}

static traffic_shaper_commit_t usercontrollerBandwidthCommit(void *context, size_t bytes, bool queued, bool remaining)
{
    usercontroller_direction_t *direction = context;
    usercontroller_tstate_t    *ts        = tunnelGetState(direction->tunnel);
    usercontroller_lstate_t    *ls        = usercontrollerBandwidthLineState(direction);
    if (usercontrollerBandwidthStopping(direction))
        return kTrafficShaperReject;
    const user_bandwidth_direction_t flow     = usercontrollerBandwidthUserDirection(direction);
    const uint64_t                   ticket   = queued ? direction->ticket : 0;
    const bool                       datagram = usercontrollerWholeRecord(direction);
    const user_delivery_decision_t   result =
        direction->line->is_packet_line
              ? authenticationclientUserCommitDelivery(
                  ts->auth_client_tunnel, &ls->handle, flow, ticket, bytes, datagram, remaining)
              : authenticationclientUserReserveDelivery(
                  ts->auth_client_tunnel, &ls->handle, flow, ticket, bytes, datagram, remaining, &direction->grant);
    switch (result)
    {
    case kUserDeliveryForward:
        return kTrafficShaperForward;
    case kUserDeliveryForwardClose:
        return kTrafficShaperForwardClose;
    case kUserDeliveryWait:
        return kTrafficShaperWait;
    case kUserDeliveryReject:
        return kTrafficShaperReject;
    }
    LOGF("UserController: invalid delivery decision");
    abortProgramNow(1);
}

/* A normal delivery can outlive the controller's slot, including every
 * final slice handed off during Finish. The dispatcher holds the line. An
 * owner-worker reference per submitted grant keeps the shared stop decision
 * and membership handle alive independently of any shaper or user table. */
typedef struct usercontroller_delivery_s
{
    struct usercontroller_meter_s *meter;
    user_delivery_grant_t          grant;
    bool                           upstream;
    bool                           settled;
} usercontroller_delivery_t;

typedef struct usercontroller_meter_s
{
    tunnel_t                 *owner;
    line_t                   *line;
    user_handle_t             user;
    unsigned                  references;
    bool                      stream;
    bool                      finished[2]; // Physical producer direction, independent of the accounting label.
    bool                      stopped;
    usercontroller_delivery_t first;
} usercontroller_meter_t;

static void usercontrollerReleaseMeter(usercontroller_meter_t *meter)
{
    assert(meter->references != 0);
    if (--meter->references == 0)
        memoryFree(meter);
}

static delivery_result_t usercontrollerCommitGrant(void *context)
{
    usercontroller_delivery_t     *delivery = context;
    usercontroller_meter_t        *meter    = delivery->meter;
    const usercontroller_tstate_t *ts       = tunnelGetState(meter->owner);
    const delivery_result_t        reject   = meter->stream ? kDeliveryFailLine : kDeliveryDrop;
    if (meter->stopped || atomicLoadExplicit(&ts->shaping_stopping, memory_order_acquire))
        return reject;
    const user_delivery_decision_t result =
        authenticationclientUserSettleDelivery(ts->auth_client_tunnel, &meter->user, &delivery->grant, true);
    delivery->settled = true;
    meter->stopped    = result != kUserDeliveryForward;
    return result == kUserDeliveryForward || result == kUserDeliveryForwardClose ? kDeliveryAccept : reject;
}

static void usercontrollerSettleGrant(void *context, bool delivered)
{
    usercontroller_delivery_t *delivery = context;
    usercontroller_meter_t    *meter    = delivery->meter;
    assert(! delivered || delivery->settled);
    if (! delivery->settled && delivery->grant.limited)
    {
        const usercontroller_tstate_t *ts = tunnelGetState(meter->owner);
        discard authenticationclientUserSettleDelivery(ts->auth_client_tunnel, &meter->user, &delivery->grant, false);
    }
    /* A permitted crossing slice is charged even if another hop still has
     * bytes. Only this producer's delivered Finish proves the end of input. */
    const bool fail = delivered && meter->stream && meter->stopped && ! meter->finished[delivery->upstream];
    if (delivery != &meter->first)
        memoryFree(delivery);
    if (fail)
        tunnelFailLine(meter->owner, meter->line);
    else if (! meter->stream && meter->stopped && lineCanStartWork(meter->line, meter->owner))
        usercontrollerCloseLine(meter->owner, meter->line, kUserControllerCloseInternal);
    usercontrollerReleaseMeter(meter);
}

static usercontroller_meter_t *usercontrollerMeter(usercontroller_direction_t *direction)
{
    usercontroller_lstate_t *ls = usercontrollerBandwidthLineState(direction);
    if (ls->meter == NULL)
    {
        ls->meter             = memoryAllocateZero(sizeof(*ls->meter));
        ls->meter->owner      = direction->tunnel;
        ls->meter->line       = direction->line;
        ls->meter->user       = ls->handle;
        ls->meter->stream     = ls->payload_mode == kUserControllerPayloadStream;
        ls->meter->references = 1;
    }
    return ls->meter;
}

static tunnel_payload_result_t usercontrollerSubmitGrant(usercontroller_direction_t *direction, sbuf_t *buf)
{
    usercontroller_meter_t *meter = usercontrollerMeter(direction);
    /* Reuse the first record on ordinary inline writes. Overlapping queued
     * submissions must own different grants even through a dispatch yield. */
    usercontroller_delivery_t *delivery = meter->references == 1 ? &meter->first : memoryAllocate(sizeof(*delivery));
    ++meter->references;
    *delivery =
        (usercontroller_delivery_t) {.meter = meter, .grant = direction->grant, .upstream = direction->upstream};
    const tunnel_payload_delivery_t guard = {
        .context = delivery, .commit = usercontrollerCommitGrant, .settle = usercontrollerSettleGrant};
    return tunnelSubmitPayload(meter->owner, meter->line, direction->upstream, buf, NULL, &guard);
}

static void usercontrollerBandwidthForward(void *context, sbuf_t *buf)
{
    usercontroller_direction_t *direction = context;
    if (! direction->line->is_packet_line)
        discard usercontrollerSubmitGrant(direction, buf);
    else if (direction->upstream)
        tunnelNextUpstreamPayload(direction->tunnel, direction->line, buf);
    else
        tunnelPrevDownstreamPayload(direction->tunnel, direction->line, buf);
}

static void usercontrollerBandwidthClose(void *context)
{
    /* A quota-ending handoff may have synchronously retired our line state. */
    usercontroller_direction_t *direction = context;
    if (direction->line != NULL)
        usercontrollerCloseLine(direction->tunnel, direction->line, kUserControllerCloseInternal);
}

static bool usercontrollerBandwidthReserve(void *context, buffer_budget_cost_t cost)
{
    usercontroller_direction_t *direction = context;
    usercontroller_tstate_t    *ts        = tunnelGetState(direction->tunnel);
    usercontroller_lstate_t    *ls        = usercontrollerBandwidthLineState(direction);
    bool                        created   = direction->ticket == 0;
    if (created)
    {
        direction->ticket = authenticationclientUserBandwidthRegister(
            ts->auth_client_tunnel, &ls->handle, usercontrollerBandwidthUserDirection(direction));
        if (direction->ticket == 0)
            return false;
    }
    if (authenticationclientUserBandwidthReserve(ts->auth_client_tunnel, &ls->handle, direction->ticket, cost))
        return true;
    if (created)
    {
        authenticationclientUserBandwidthCancel(
            ts->auth_client_tunnel, &ls->handle, usercontrollerBandwidthUserDirection(direction), direction->ticket);
        direction->ticket = 0;
    }
    return false;
}

static void usercontrollerBandwidthRelease(void *context, buffer_budget_cost_t cost)
{
    usercontroller_direction_t *direction = context;
    usercontroller_tstate_t    *ts        = tunnelGetState(direction->tunnel);
    usercontroller_lstate_t    *ls        = usercontrollerBandwidthLineState(direction);
    assert(direction->ticket != 0);
    authenticationclientUserBandwidthRelease(ts->auth_client_tunnel, &ls->handle, direction->ticket, cost);
}

static void usercontrollerBandwidthStateChanged(void *context, bool has_work, bool paused)
{
    usercontroller_direction_t *direction = context;
    usercontroller_tstate_t    *ts        = tunnelGetState(direction->tunnel);
    usercontroller_lstate_t    *ls        = usercontrollerBandwidthLineState(direction);
    if (direction->ticket == 0)
        return;
    if (! has_work)
    {
        authenticationclientUserBandwidthCancel(
            ts->auth_client_tunnel, &ls->handle, usercontrollerBandwidthUserDirection(direction), direction->ticket);
        direction->ticket = 0;
        return;
    }
    authenticationclientUserBandwidthSetEligible(ts->auth_client_tunnel,
                                                 &ls->handle,
                                                 usercontrollerBandwidthUserDirection(direction),
                                                 direction->ticket,
                                                 ! paused && ! usercontrollerBandwidthStopping(direction));
}

static const traffic_shaper_ops_t usercontrollerBandwidthOps = {
    .preview       = usercontrollerBandwidthPreview,
    .commit        = usercontrollerBandwidthCommit,
    .forward       = usercontrollerBandwidthForward,
    .close         = usercontrollerBandwidthClose,
    .reserve       = usercontrollerBandwidthReserve,
    .release       = usercontrollerBandwidthRelease,
    .state_changed = usercontrollerBandwidthStateChanged,
};

static void bandwidthProgress(tunnel_t *t, line_t *line)
{
    usercontroller_lstate_t *ls = usercontrollerGetLineState(t, line);
    trafficshaperProgress(&ls->directions[0].shaper, &ls->directions[1].shaper);
}

static void uploadWritable(tunnel_t *t, line_t *line)
{
    trafficshaperWritable(&usercontrollerGetLineState(t, line)->directions[0].shaper);
}

static void downloadWritable(tunnel_t *t, line_t *line)
{
    trafficshaperWritable(&usercontrollerGetLineState(t, line)->directions[1].shaper);
}

void usercontrollerBindBandwidth(tunnel_t *t)
{
    // Worker packet lines retain the explicit producer mapping.
    t->fnPacketPauseU    = usercontrollerTunnelUpstreamPause;
    t->fnPacketResumeU   = usercontrollerTunnelUpstreamResume;
    t->fnPacketPauseD    = usercontrollerTunnelDownstreamPause;
    t->fnPacketResumeD   = usercontrollerTunnelDownstreamResume;
    t->onProtocolProgress = bandwidthProgress;
    t->onRetryUpstream   = uploadWritable;
    t->onRetryDownstream = downloadWritable;
}

void usercontrollerBandwidthInitialize(tunnel_t *t, line_t *l)
{
    usercontroller_lstate_t *ls = usercontrollerGetLineState(t, l);
    const bool               records = l->is_packet_line || ls->payload_mode == kUserControllerPayloadDatagram;
    if (records)
        bufferbudgetInit(&ls->budget, (buffer_budget_cost_t) {.bytes = 1024U * 1024U, .charge = 2U * 1024U * 1024U});
    for (unsigned i = 0; i < 2; ++i)
    {
        usercontroller_direction_t *direction = &ls->directions[i];
        direction->tunnel                     = t;
        direction->line                       = l;
        direction->upstream                   = i == 0;
        trafficshaperInit(&direction->shaper,
                          l,
                          t,
                          direction->upstream,
                          records ? &ls->budget : NULL,
                          &usercontrollerBandwidthOps,
                          direction,
                          ls->payload_mode == kUserControllerPayloadDatagram ? kTrafficShaperDatagram
                                                                             : kTrafficShaperStream,
                          0,
                          true);
    }
}

void usercontrollerBandwidthQuiesce(usercontroller_lstate_t *ls)
{
    for (unsigned i = 0; i < 2; ++i)
        trafficshaperQuiesce(&ls->directions[i].shaper);
}

void usercontrollerBandwidthDestroy(usercontroller_lstate_t *ls)
{
    for (unsigned i = 0; i < 2; ++i)
    {
        usercontrollerLogOversize(&ls->directions[i], logRateLimiterFlush(&ls->directions[i].oversize_drops));
        trafficshaperDestroy(&ls->directions[i].shaper);
    }
    bufferbudgetAssertEmpty(&ls->budget);
    if (ls->meter != NULL)
        usercontrollerReleaseMeter(ls->meter);
}

/* An eligible whole delivery can go directly to dispatch. Unlimited
 * streams also relay through advisory pressure. A retained suffix always
 * returns through the writer, including after a policy change. */
static traffic_shaper_commit_t usercontrollerImmediateGrant(usercontroller_direction_t *direction, size_t length,
                                                            bool allow_limited)
{
    usercontroller_tstate_t *ts = tunnelGetState(direction->tunnel);
    usercontroller_lstate_t *ls = usercontrollerBandwidthLineState(direction);
    user_bandwidth_result_t  preview =
        authenticationclientUserBandwidthPreview(ts->auth_client_tunnel,
                                                 &ls->handle,
                                                 usercontrollerBandwidthUserDirection(direction),
                                                 0,
                                                 length,
                                                 usercontrollerWholeRecord(direction));
    if (preview.decision != kUserDeliveryForward || preview.grant < length || (preview.limited && ! allow_limited))
        return kTrafficShaperWait;
    return usercontrollerBandwidthCommit(direction, length, false, false);
}

input_result_t usercontrollerReceive(tunnel_t *t, line_t *l, input_t *input, bool upstream)
{
    usercontroller_lstate_t *ls = usercontrollerGetLineState(t, l);
    if (l->is_packet_line && ls->phase != kUserControllerOpen)
    {
        inputDrop(input);
        return kInputReady;
    }
    if (! ls->managed)
    {
        inputForward(input);
        return kInputReady;
    }

    // First use is an arrival effect. Only delivery can consume quota.
    if (! inputIsRetry(input) && usercontrollerObserveDirectional(t, ls, inputLength(input), upstream))
    {
        usercontrollerLogActiveClose(t, l, ls, "disabled, expired, traffic quota reached, or user removed");
        inputDrop(input);
        usercontrollerCloseLine(t, l, kUserControllerCloseInternal);
        return kInputReady;
    }
    if (l->is_packet_line || ls->payload_mode == kUserControllerPayloadDatagram)
    {
        usercontrollerSubmitRecord(t, l, inputTake(input), upstream);
        return kInputReady;
    }

    usercontroller_direction_t *direction = &ls->directions[upstream ? 0 : 1];
    // A live relay can still be draining writes for a reader that has left.
    // Let the shaper discard those replies before reserving an immediate grant.
    if (! inputIsRetry(input) && ! tunnelInputReleasing(t, l, upstream) &&
        inputLength(input) <= kTunnelPayloadHandoffBytes && ! usercontrollerBandwidthStopping(direction) &&
        ! tunnelStreamReaderGone(t, l, upstream))
    {
        traffic_shaper_commit_t decision =
            usercontrollerImmediateGrant(direction, inputLength(input), ! tunnelConsumerPaused(t, l, upstream));
        if (decision == kTrafficShaperForward)
        {
            usercontrollerBandwidthForward(direction, inputTake(input));
            return kInputReady;
        }
        if (decision == kTrafficShaperReject)
        {
            usercontrollerCloseLine(t, l, kUserControllerCloseInternal);
            return kInputReady;
        }
    }
    return trafficshaperWriteStream(&direction->shaper, input);
}

void usercontrollerSubmitRecord(tunnel_t *t, line_t *l, sbuf_t *buf, bool upstream)
{
    usercontroller_lstate_t    *ls        = usercontrollerGetLineState(t, l);
    usercontroller_direction_t *direction = &ls->directions[upstream ? 0 : 1];
    assert(usercontrollerWholeRecord(direction));
    if (usercontrollerBandwidthStopping(direction))
    {
        lineReuseBuffer(l, buf);
        usercontrollerCloseLine(t, l, kUserControllerCloseInternal);
        return;
    }
    if (sbufGetLength(buf) > 65535U)
    {
        direction->last_oversize_bytes = sbufGetLength(buf);
        /* Oversized datagrams may arrive in every packet of a receive burst. */
        usercontrollerLogOversize(direction, logRateLimiterRecordImmediate(&direction->oversize_drops, 1000));
        lineReuseBuffer(l, buf);
        return;
    }
    if (! trafficshaperPending(&direction->shaper) && ! direction->shaper.packet_hold)
    {
        const traffic_shaper_commit_t decision = usercontrollerImmediateGrant(direction, sbufGetLength(buf), false);
        if (decision == kTrafficShaperForward || decision == kTrafficShaperForwardClose)
        {
            usercontrollerBandwidthForward(direction, buf);
            if (decision == kTrafficShaperForwardClose)
                usercontrollerBandwidthClose(direction);
            return;
        }
        if (decision == kTrafficShaperReject)
        {
            lineReuseBuffer(l, buf);
            usercontrollerCloseLine(t, l, kUserControllerCloseInternal);
            return;
        }
    }
    if (trafficshaperSubmitRecord(&direction->shaper, buf) == kTrafficShaperRefused)
        lineReuseBuffer(l, buf);
}

void usercontrollerBandwidthSetExternalPause(tunnel_t *t, line_t *l, bool upstream, bool paused)
{
    usercontroller_lstate_t    *ls        = usercontrollerGetLineState(t, l);
    usercontroller_direction_t *direction = &ls->directions[upstream ? 0 : 1];
    assert(l->is_packet_line);
    if (ls->phase != kUserControllerOpen || direction->shaper.stopped)
        return;
    bool limited = false;
    if (ls->managed)
    {
        usercontroller_tstate_t *ts = tunnelGetState(t);
        user_bandwidth_result_t  result =
            authenticationclientUserBandwidthPreview(ts->auth_client_tunnel,
                                                     &ls->handle,
                                                     usercontrollerBandwidthUserDirection(direction),
                                                     direction->ticket,
                                                     0,
                                                     usercontrollerWholeRecord(direction));
        limited = result.limited;
    }
    if (! limited && ! trafficshaperPending(&direction->shaper) && ! direction->shaper.packet_hold)
    {
        direction->shaper.explicit_pause = paused;
        if (upstream)
            (paused ? tunnelPacketPrevDownstreamPause : tunnelPacketPrevDownstreamResume)(t, l);
        else
            (paused ? tunnelPacketNextUpstreamPause : tunnelPacketNextUpstreamResume)(t, l);
        return;
    }
    trafficshaperSetExternalPause(&direction->shaper, paused);
}

void usercontrollerFlushAccepted(tunnel_t *t, line_t *l, bool upstream)
{
    usercontroller_lstate_t    *ls        = usercontrollerGetLineState(t, l);
    usercontroller_direction_t *direction = &ls->directions[upstream ? 0 : 1];
    if (ls->payload_mode != kUserControllerPayloadStream || tunnelchainIsWorkerPacketLine(t->chain, l) || ! ls->managed)
        return;

    input_t *input = tunnelInput(t, l, upstream);
    if (ls->meter == NULL && ! inputHasItem(input))
        return;
    /* A grant already in dispatch may settle after this slot retires. */
    usercontroller_meter_t *meter = usercontrollerMeter(direction);
    meter->finished[upstream]     = true;
    trafficshaperStartFinish(&direction->shaper, &ls->directions[upstream ? 1 : 0].shaper);
    sbuf_t *buffer;
    while (inputHasItem(input) && tunnelCanSend(t, l, upstream))
    {
        if (meter->stopped || usercontrollerBandwidthStopping(direction) ||
            (buffer = trafficshaperTakeForFinish(&direction->shaper, input, kUserBandwidthStreamQuantum)) == NULL)
        {
            tunnelFailLine(t, l);
            return;
        }
        /* Orderly close waives pacing, not the eligibility and quota gate.
         * A queued Init may still own the next receiver's startup. */
        direction->grant                     = (user_delivery_grant_t) {.bytes     = sbufGetLength(buffer),
                                                                        .direction = usercontrollerBandwidthUserDirection(direction)};
        const tunnel_payload_result_t result = usercontrollerSubmitGrant(direction, buffer);
        if (result == kTunnelPayloadRefused)
        {
            tunnelFailLine(t, l);
            return;
        }
    }
}
