#include "rtmp_tunnel.h"

#include "loggers/network_logger.h"
#include "net/tunnel_dispatch.h"

typedef struct rtmp_tstate_s
{
    rtmp_settings_t      settings;
    const rtmp_output_t *output;
    rtmp_role_t          role;
} rtmp_tstate_t;

typedef enum rtmp_deadline_e
{
    kRtmpNoDeadline,
    kRtmpSetupDeadline,
    kRtmpSendDeadline
} rtmp_deadline_t;

enum
{
    kRtmpPumpWorkLimit = 64
};

typedef struct rtmp_handoff_s
{
    struct rtmp_lstate_s *owner;
    bool                  wire;
} rtmp_handoff_t;

typedef struct rtmp_lstate_s
{
    rtmp_session_t        *session;
    line_t                *line;
    tunnel_t              *tunnel;
    wloop_t               *loop;
    wtimer_t              *timer;
    wloop_deferred_t       pump_deferred;
    tunnel_feedback_wait_t pump_feedback;
    tunnel_feedback_wait_t wire_ready;
    tunnel_feedback_wait_t plain_ready;
    tunnel_feedback_wait_t input_drained;
    tunnel_drain_t         pump_drain;
    tunnel_drain_t         timer_drain;
    rtmp_handoff_t        *handoff[2];
    uint64_t               started_us;
    uint64_t               deadline_us;
    uint8_t                pump_work;
    rtmp_deadline_t     deadline : 8;
    bool                   finishing_application : 1;
    bool                   terminal_receive : 1;
    bool                   application_blocked : 1;
    bool                next_admitted : 1;

    /* Pressure on application input, toward the carrier. */
    bool defer_app_resume : 1;
    bool deferred_carrier_pause : 1;
    bool carrier_write_paused : 1;
    bool application_read_paused : 1;

    /* Pressure on carrier input, toward the application. */
    bool application_write_paused : 1;
    bool rx_high_water_reached : 1;
    bool carrier_read_paused : 1;
} rtmp_lstate_t;

static void rtmpCancelDeadline(rtmp_lstate_t *ls)
{
    tunnelCancelDrain(&ls->timer_drain);
    wtimerDeleteAndClear(&ls->timer);
    ls->deadline    = kRtmpNoDeadline;
    ls->deadline_us = 0;
}

static void rtmpCancelWakeups(rtmp_lstate_t *ls)
{
    tunnelCancelDrain(&ls->pump_drain);
    tunnelCancelFeedback(&ls->input_drained);
    tunnelCancelFeedback(&ls->pump_feedback);
    tunnelCancelFeedback(&ls->wire_ready);
    tunnelCancelFeedback(&ls->plain_ready);
    if (wloopDeferPending(&ls->pump_deferred))
        discard wloopDeferCancel(ls->loop, &ls->pump_deferred);
    rtmpCancelDeadline(ls);
}

static void rtmpDestroyLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard        reason;
    rtmp_lstate_t *ls = lineGetState(l, t);
    rtmpCancelWakeups(ls);
    for (unsigned i = 0; i < 2; ++i)
        if (ls->handoff[i])
            ls->handoff[i]->owner = NULL;
    if (ls->session != NULL)
        rtmpSessionDestroy(ls->session);
    lineZeroState(ls, sizeof(*ls));
}

static void rtmpFail(tunnel_t *t, line_t *line, const char *reason)
{
    LOGW("%s: %s", tunnelGetNode(t)->type, reason);
    tunnelFailLine(t, line);
}

/* Ordered carrier EOF seals the wire before its Finish reaches RTMP.
 * Earlier writes still belong to the carrier under the line deadline.
 * Application EOF alone can still need negotiation and send credit. */
static bool rtmpStopDeadlineIfCarrierGone(rtmp_lstate_t *ls)
{
    const rtmp_tstate_t *ts = tunnelGetState(ls->tunnel);
    if (! tunnelStreamReaderGone(ls->tunnel, ls->line, ts->role == kRtmpClientRole))
        return false;
    rtmpCancelDeadline(ls);
    return true;
}

static void rtmpTimeout(void *user)
{
    rtmp_lstate_t *ls = user;
    if (rtmpStopDeadlineIfCarrierGone(ls))
        return;
    rtmpFail(ls->tunnel,
             ls->line,
             ls->deadline == kRtmpSetupDeadline ? "session setup timed out" : "application output stalled");
}

static void rtmpDeadlineExpired(wtimer_t *timer)
{
    rtmp_lstate_t *ls = weventGetUserdata(timer);
    assert(ls != NULL && ls->timer == timer && ls->session != NULL);

    /* The event loop releases the executing one-shot. */
    ls->timer = NULL;
    discard tunnelRunDrain(&ls->timer_drain, rtmpTimeout, ls);
}

static bool rtmpSetDeadline(rtmp_lstate_t *ls, rtmp_deadline_t deadline, uint32_t delay_ms)
{
    const uint64_t now = getHRTimeUs();
    if (! tunnelRetainDrain(ls->tunnel, ls->line, &ls->timer_drain))
        return false;
    if (ls->timer == NULL)
    {
        ls->timer = wtimerAddDeadline(ls->loop, rtmpDeadlineExpired, delay_ms);
        if (ls->timer == NULL)
            return false;
        weventSetUserData(ls->timer, ls);
    }
    else if (! wtimerReset(ls->timer, delay_ms))
        return false;
    ls->deadline    = deadline;
    ls->deadline_us = now + (uint64_t) delay_ms * 1000U;
    return true;
}

/* A withdrawn Pause or the last handoff can leave both edges sealed.
 * The carrier still owns earlier writes and needs its own wake to drain. */
static bool rtmpDrainCanceled(const rtmp_lstate_t *ls)
{
    return tunnelOutputSealed(ls->tunnel, ls->line, true) && tunnelOutputSealed(ls->tunnel, ls->line, false);
}

/* The first credit stall opens carrier reads for ACKs through the blocked tail.
 * Only application wire progress refreshes the deadline. Clear both obligations
 * before a callback can synchronously refill an emptied queue. */
static bool rtmpUpdateSendDeadline(rtmp_lstate_t *ls, const rtmp_tstate_t *ts, bool sent_data)
{
    if (ls->deadline == kRtmpSendDeadline)
    {
        // Bytes already parked at this input belong to the same stalled
        // send queue. A new refill from Resume starts with fresh credit.
        if (! rtmpSessionHasTxTail(ls->session) &&
            ! tunnelReceiverPayloadPending(ls->tunnel, ls->line, ts->role == kRtmpClientRole))
        {
            rtmpCancelDeadline(ls);
            return true;
        }
        if (! sent_data)
            return true;
    }
    else if (! rtmpSessionNeedsSendCredit(ls->session))
    {
        return true;
    }
    return rtmpStopDeadlineIfCarrierGone(ls) || rtmpSetDeadline(ls, kRtmpSendDeadline, ts->settings.send_timeout_ms);
}

static void rtmpPump(rtmp_lstate_t *ls, bool continued);
static void rtmpPumpAfterFeedback(void *userdata);

static void rtmpWait(rtmp_lstate_t *ls, tunnel_feedback_wait_t *wait, bool upstream, tunnel_decision_kind_t kind)
{
    if (tunnelFeedbackPending(wait) || rtmpDrainCanceled(ls))
        return;
    if (! tunnelDecide(ls->tunnel, ls->line, upstream, kind, true, wait, rtmpPumpAfterFeedback, ls))
        tunnelFailLine(ls->tunnel, ls->line);
}

static void rtmpPublishAppPressure(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, const rtmp_tstate_t *ts)
{
    const bool upstream = ts->role == kRtmpClientRole;
    if (ls->finishing_application || (! upstream && ! ls->next_admitted))
        return;

    const bool received = ls->carrier_write_paused && ! ls->deferred_carrier_pause;
    const bool paused   = received || ls->defer_app_resume || rtmpSessionHasTxTail(ls->session) ||
                        (ls->application_read_paused && tunnelFeedbackPending(&ls->wire_ready));
    if (ls->application_blocked != paused)
    {
        ls->application_blocked = paused;
        if (upstream)
            (paused ? tunnelBlockUpstreamPayload : tunnelUnblockUpstreamPayload)(t, l);
        else
            (paused ? tunnelBlockDownstreamPayload : tunnelUnblockDownstreamPayload)(t, l);
    }
    if (ls->application_read_paused == paused || ! tunnelCanSend(t, l, ! upstream))
        return;

    // Replay the next already submitted input under the same producer hold.
    if (! paused && tunnelReceiverPayloadPending(t, l, upstream))
    {
        rtmpWait(ls, &ls->input_drained, upstream, kTunnelDecisionInputDrained);
        return;
    }
    ls->application_read_paused = paused;
    ts->output->application_pressure(t, l, paused);
    // A cooperative producer can immediately refill from Resume. Keep
    // using the current work allowance across that queued reaction.
    if (! paused)
        rtmpWait(ls, &ls->pump_feedback, upstream, kTunnelDecisionReady);
}

static void rtmpPublishCarrierPressure(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, const rtmp_tstate_t *ts)
{
    const size_t pending = rtmpSessionPendingRx(ls->session);
    ls->rx_high_water_reached =
        ls->rx_high_water_reached ? pending > RTMP_SESSION_LOW_WATER : pending >= RTMP_SESSION_HIGH_WATER;

    const bool reading_for_ack = ls->finishing_application || ls->deadline == kRtmpSendDeadline;
    const bool delivering      = ls->carrier_read_paused && tunnelFeedbackPending(&ls->plain_ready);
    const bool paused          = (ls->rx_high_water_reached || ls->application_write_paused || delivering) &&
                        rtmpSessionIsActive(ls->session) && ! reading_for_ack;
    if (ls->carrier_read_paused == paused)
    {
        return;
    }
    ls->carrier_read_paused = paused;
    ts->output->carrier_pressure(t, l, paused);
}

static delivery_result_t rtmpCommit(void *userdata)
{
    discard userdata;
    // The RTMP session already committed this complete chunk's wire credit.
    return kDeliveryAccept;
}

static void rtmpSettle(void *userdata, bool delivered)
{
    rtmp_handoff_t *item = userdata;
    rtmp_lstate_t  *ls   = item->owner;
    if (ls)
    {
        assert(ls->handoff[item->wire] == item);
        ls->handoff[item->wire]       = NULL;
        const rtmp_tstate_t *ts       = tunnelGetState(ls->tunnel);
        const bool           upstream = item->wire == (ts->role == kRtmpClientRole);
        if (! delivered && tunnelCanSend(ls->tunnel, ls->line, upstream))
            tunnelFailLine(ls->tunnel, ls->line);
    }
    memoryFree(item);
}

static bool rtmpSend(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, const rtmp_tstate_t *ts, bool wire, size_t length)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    sbuf_t        *buf  = bufferpoolTryGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
    if (buf == NULL)
    {
        rtmpFail(t, l, "output buffer geometry refused");
        return false;
    }
    bool   sent_application_data = false;
    size_t taken = wire ? rtmpSessionTakeWire(ls->session, sbufGetMutablePtr(buf), length, &sent_application_data)
                        : rtmpSessionTakePlain(ls->session, sbufGetMutablePtr(buf), length);
    if (taken != length)
    {
        LOGF("%s: queued output length changed without dispatch", tunnelGetNode(t)->type);
        abortProgramNow(1);
    }
    if (sent_application_data)
    {
        /* Only one encoded message is staged. Pack its complete, credit-eligible
         * chunks into this buffer without waiting for more data or another ACK. */
        const size_t capacity = sbufGetWritableCapacity(buf);
        size_t       extra;
        while ((extra = rtmpSessionTakeWire(ls->session, sbufGetMutablePtr(buf) + taken, capacity - taken, NULL)) != 0)
            taken += extra;
    }
    sbufSetLength(buf, taken);

    if (wire && ! rtmpUpdateSendDeadline(ls, ts, sent_application_data))
    {
        bufferpoolReuseBuffer(pool, buf);
        rtmpFail(t, l, "could not update the application output deadline");
        return false;
    }
    /* A last write can cause a reverse Pause. Keep the existing producer
     * hold until that feedback has had its turn. */
    if (sent_application_data && ! rtmpSessionHasTxTail(ls->session))
        ls->defer_app_resume = true;
    const bool upstream = wire == (ts->role == kRtmpClientRole);
    if (ls->terminal_receive)
        return tunnelSubmitPayload(t, l, upstream, buf, NULL, NULL) != kTunnelPayloadRefused;

    // Only this handoff is a prerequisite. Waiting for all Payloads would
    // include requests parked at this writer's own input gate.
    assert(! ls->handoff[wire]);
    rtmp_handoff_t *item                   = memoryAllocate(sizeof(*item));
    *item                                  = (rtmp_handoff_t) {.owner = ls, .wire = wire};
    ls->handoff[wire]                      = item;
    const tunnel_payload_delivery_t grant  = {.context = item, .commit = rtmpCommit, .settle = rtmpSettle};
    const tunnel_payload_result_t   result = tunnelSubmitPayload(t, l, upstream, buf, NULL, &grant);
    if (result == kTunnelPayloadRefused)
        return false;
    if (result == kTunnelPayloadQueued || tunnelNeighborPayloadBlocked(t, l, upstream) ||
        tunnelPressurePending(t, l, upstream))
        rtmpWait(ls, wire ? &ls->wire_ready : &ls->plain_ready, upstream, kTunnelDecisionWritable);
    return ! l->aborting;
}

/* Once the carrier is gone, no new input can extend this terminal batch.
 * WW orders the admitted payloads before Finish at the surviving receiver,
 * including deliveries queued behind its gate. */
static void rtmpFinishReceive(rtmp_lstate_t *ls, bool local)
{
    tunnel_t            *t        = ls->tunnel;
    line_t              *l        = ls->line;
    const rtmp_tstate_t *ts       = tunnelGetState(t);
    const bool           upstream = ts->role == kRtmpServerRole;
    ls->terminal_receive          = true;
    rtmpCancelWakeups(ls);
    while (tunnelCanSend(t, l, upstream))
    {
        const size_t length = rtmpSessionPeekPlain(ls->session);
        if (length)
        {
            if (! rtmpSend(t, l, ls, ts, false, length))
                break;
            continue;
        }
        bool progress;
        if (! rtmpSessionStepReceive(ls->session, &progress))
        {
            rtmpFail(t, l, "invalid final carrier input");
            return;
        }
        if (! progress)
            break;
    }
    if (local && ! l->aborting)
    {
        if (ls->finishing_application)
            tunnelCompleteFinish(t, l);
        else
            tunnelCloseFrom(t, l);
    }
}

static void rtmpPumpNewTurn(void *userdata)
{
    rtmp_lstate_t *ls = userdata;
    ls->pump_work     = 0;
    rtmpPumpAfterFeedback(ls);
}

static void rtmpPumpDeferred(void *userdata)
{
    rtmp_lstate_t *ls = userdata;
    discard        tunnelRunDrain(&ls->pump_drain, rtmpPumpNewTurn, ls);
}

static void rtmpYield(rtmp_lstate_t *ls)
{
    if (rtmpDrainCanceled(ls))
        return;
    if (! tunnelRetainDrain(ls->tunnel, ls->line, &ls->pump_drain) ||
        ! wloopDefer(ls->loop, &ls->pump_deferred, rtmpPumpDeferred, ls))
        rtmpFail(ls->tunnel, ls->line, "pump continuation refused");
}

static void rtmpPumpAfterFeedback(void *userdata)
{
    rtmp_lstate_t *ls = userdata;
    if (ls->defer_app_resume && ! tunnelFeedbackPending(&ls->wire_ready) && ! ls->handoff[true] &&
        ! wloopDeferPending(&ls->pump_deferred))
    {
        const rtmp_tstate_t *ts       = tunnelGetState(ls->tunnel);
        const bool           upstream = ts->role == kRtmpClientRole;
        if (tunnelNeighborPayloadBlocked(ls->tunnel, ls->line, upstream) ||
            tunnelPressurePending(ls->tunnel, ls->line, upstream))
            rtmpWait(ls, &ls->wire_ready, upstream, kTunnelDecisionWritable);
        else
            ls->defer_app_resume = false;
    }
    rtmpPump(ls, true);
}

static void rtmpPressureChanged(rtmp_lstate_t *ls, bool paused, bool wire)
{
    const rtmp_tstate_t *ts = tunnelGetState(ls->tunnel);
    if (! paused)
        rtmpWait(ls,
                 wire ? &ls->wire_ready : &ls->plain_ready,
                 wire == (ts->role == kRtmpClientRole),
                 kTunnelDecisionWritable);
    else
        rtmpPump(ls, false);
}

static bool rtmpAcceptPublication(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, const rtmp_tstate_t *ts)
{
    if (! ls->next_admitted)
    {
        ls->next_admitted = true;
        tunnelNextUpstreamInit(t, l);
    }
    // A delayed Init can fail before the backend accepts the publication.
    if (! tunnelCanSend(t, l, true))
    {
        /* A backend that closed during Init cannot accept publication.
         * Its queued greeting can still reach us before its Finish. */
        if (rtmpSessionHasTxTail(ls->session) && tunnelCanSend(t, l, false))
            rtmpFail(t, l, "backend closed with pending data before publication");
        return false;
    }
    if (! tunnelNeighborIsAttached(t, l, true))
    {
        rtmpWait(ls, &ls->pump_feedback, true, kTunnelDecisionInit);
        return false;
    }
    ls->deferred_carrier_pause = false;
    rtmpPublishAppPressure(t, l, ls, ts);
    if (! rtmpSessionAccept(ls->session))
    {
        rtmpFail(t, l, "could not queue publication acceptance");
        return false;
    }
    return true;
}

static void rtmpPump(rtmp_lstate_t *ls, bool continued)
{
    tunnel_t            *t  = ls->tunnel;
    line_t              *l  = ls->line;
    const rtmp_tstate_t *ts = tunnelGetState(t);
    if (wloopDeferPending(&ls->pump_deferred) || tunnelFeedbackPending(&ls->pump_feedback))
    {
        rtmpPublishAppPressure(t, l, ls, ts);
        if (rtmpSessionPendingRx(ls->session) >= RTMP_SESSION_HIGH_WATER && ! ls->carrier_read_paused)
            rtmpPublishCarrierPressure(t, l, ls, ts);
        return;
    }
    if (! continued)
        ls->pump_work = 0;
    while (ls->pump_work < kRtmpPumpWorkLimit)
    {
        const uint64_t now = getHRTimeUs();
        if (ls->deadline != kRtmpNoDeadline && now >= ls->deadline_us)
        {
            rtmpTimeout(ls);
            return;
        }
        if (ls->deadline == kRtmpSetupDeadline && rtmpSessionIsActive(ls->session))
            rtmpCancelDeadline(ls);
        /* Finish may still be parked behind an upload. A refused reply
         * would stop the pump before it reads that upload's ACK. */
        if (tunnelOutputSealed(t, l, ts->role == kRtmpServerRole))
            rtmpSessionDiscardDecoded(ls->session);
        if (ls->finishing_application && ! rtmpSessionHasTxTail(ls->session) && ! ls->handoff[true])
        {
            tunnelCompleteFinish(t, l);
            return;
        }
        rtmpPublishAppPressure(t, l, ls, ts);
        rtmpPublishCarrierPressure(t, l, ls, ts);
        if (tunnelFeedbackPending(&ls->pump_feedback))
            return;
        ++ls->pump_work;
        if (rtmpSessionPublishPending(ls->session))
        {
            if (! rtmpAcceptPublication(t, l, ls, ts))
                return;
            continue;
        }
        const size_t wire = tunnelFeedbackPending(&ls->wire_ready) || ls->handoff[true]
                                ? 0
                                : rtmpSessionPeekWire(ls->session, ls->carrier_write_paused);
        if (wire)
        {
            if (! rtmpSend(t, l, ls, ts, true, wire))
                return;
            if (ls->defer_app_resume)
            {
                if (! continued)
                    rtmpYield(ls);
                else
                    rtmpWait(ls, &ls->wire_ready, ts->role == kRtmpClientRole, kTunnelDecisionWritable);
                return;
            }
            continue;
        }
        const size_t plain =
            ls->application_write_paused || tunnelFeedbackPending(&ls->plain_ready) || ls->handoff[false]
                ? 0
                : rtmpSessionPeekPlain(ls->session);
        if (plain)
        {
            if (! rtmpSend(t, l, ls, ts, false, plain))
                return;
            if (! continued && (rtmpSessionPendingRx(ls->session) != 0 || ls->rx_high_water_reached))
            {
                rtmpYield(ls);
                return;
            }
            continue;
        }
        bool progress = false;
        if (! rtmpSessionStep(ls->session, (uint32_t) ((now - ls->started_us) / 1000U), &progress))
        {
            rtmpFail(t, l, "RTMP protocol or session limit failure");
            return;
        }
        if (rtmpSessionPeerClosed(ls->session))
        {
            rtmpFinishReceive(ls, true);
            return;
        }
        if (! rtmpUpdateSendDeadline(ls, ts, false))
        {
            rtmpFail(t, l, "could not arm the application output deadline");
            return;
        }
        if (! progress)
            return;
    }
    rtmpPublishCarrierPressure(t, l, ls, ts);
    rtmpYield(ls);
}

bool rtmpInitLine(tunnel_t *t, line_t *l)
{
    const rtmp_tstate_t   *ts       = tunnelGetState(t);
    const rtmp_settings_t *settings = &ts->settings;
    rtmp_lstate_t         *ls       = lineGetState(l, t);
    assert(! tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l));
    assert(lineIsOnCurrentWorker(l));

    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l);
        return false;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    *ls = (rtmp_lstate_t) {.line = l, .tunnel = t, .loop = getWorkerLoop(lineGetWID(l)), .started_us = getHRTimeUs()};
    ls->session = rtmpSessionCreate(ts->role == kRtmpServerRole,
                                    settings->app,
                                    settings->stream,
                                    settings->tc_url,
                                    settings->block_size,
                                    settings->peer_bandwidth_window);
    if (ls->session == NULL || ! rtmpSetDeadline(ls, kRtmpSetupDeadline, settings->setup_timeout_ms))
    {
        LOGW("%s: could not initialize the RTMP session", tunnelGetNode(t)->type);
        tunnelCloseFrom(t, l);
        return false;
    }
    return true;
}

void rtmpStartCarrier(tunnel_t *t, line_t *l)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    ls->next_admitted = true;
    tunnelNextUpstreamInit(t, l);
    if (rtmpSessionStart(ls->session))
        rtmpPump(ls, false);
    else
        rtmpFail(t, l, "could not start the RTMP handshake");
}

void rtmpNextEstablished(tunnel_t *t, line_t *l)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    assert(ls->session != NULL && ls->next_admitted);
    if (ls->finishing_application || ls->terminal_receive)
    {
        return;
    }

    tunnelPrevDownstreamEst(t, l);
}

static bool rtmpCanAcceptInput(const rtmp_lstate_t *ls)
{
    return ls->session != NULL && ! ls->terminal_receive;
}

static void rtmpQueuePayload(tunnel_t *t, line_t *l, sbuf_t *buf, bool application)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    if (! rtmpCanAcceptInput(ls) || (application && ls->finishing_application))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    assert((((const rtmp_tstate_t *) tunnelGetState(t))->role == kRtmpClientRole) == application || ls->next_admitted);
    if (sbufIsSplice(buf))
    {
        lineReuseBuffer(l, buf);
        rtmpFail(t, l, "received a nonresident buffer");
        return;
    }
    const bool queued = application ? rtmpSessionQueuePlain(ls->session, sbufGetRawPtr(buf), sbufGetLength(buf))
                                    : rtmpSessionQueueCarrier(ls->session, sbufGetRawPtr(buf), sbufGetLength(buf));
    lineReuseBuffer(l, buf);
    if (! queued)
    {
        rtmpFail(t, l, "pending stream input exceeded its limit");
        return;
    }
    rtmpPump(ls, false);
}

void rtmpSubmitApplication(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rtmpQueuePayload(t, l, buf, true);
}

void rtmpSubmitCarrier(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rtmpQueuePayload(t, l, buf, false);
}

void rtmpSetApplicationPaused(tunnel_t *t, line_t *l, bool paused)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    if (! rtmpCanAcceptInput(ls))
        return;
    ls->application_write_paused = paused;
    rtmpPressureChanged(ls, paused, false);
}

void rtmpSetCarrierPaused(tunnel_t *t, line_t *l, bool paused)
{
    const rtmp_tstate_t *ts = tunnelGetState(t);
    rtmp_lstate_t       *ls = lineGetState(l, t);
    if (! rtmpCanAcceptInput(ls))
        return;
    ls->carrier_write_paused   = paused;
    ls->deferred_carrier_pause = ts->role == kRtmpServerRole && paused && ! ls->next_admitted;
    rtmpPressureChanged(ls, paused, true);
}

void rtmpApplicationFinish(tunnel_t *t, line_t *l)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    if (! rtmpSessionHasTxTail(ls->session) && ! ls->handoff[true])
        return;
    // Keep negotiation and ACK input available while the accepted upload
    // drains. The departed application can no longer consume responses.
    ls->finishing_application    = true;
    ls->application_write_paused = false;
    tunnelCancelFeedback(&ls->input_drained);
    tunnelCancelFeedback(&ls->plain_ready);
    tunnelDeferFinish(t, l);
    rtmpPump(ls, false);
}

void rtmpCarrierFinish(tunnel_t *t, line_t *l)
{
    rtmpFinishReceive(lineGetState(l, t), false);
}

tunnel_t *rtmpTunnelCreate(node_t *node, const rtmp_settings_t *settings, rtmp_role_t role, const rtmp_output_t *output)
{
    assert(node != NULL && settings != NULL && output != NULL);
    tunnel_t *t = tunnelCreate(node, sizeof(rtmp_tstate_t), sizeof(rtmp_lstate_t));
    if (t != NULL)
    {
        t->onLineCleanup  = rtmpDestroyLine;
        rtmp_tstate_t *ts = tunnelGetState(t);
        *ts               = (rtmp_tstate_t) {.settings = *settings, .role = role, .output = output};
    }
    return t;
}
