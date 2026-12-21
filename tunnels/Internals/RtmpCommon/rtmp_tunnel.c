#include "rtmp_tunnel.h"

#include "loggers/network_logger.h"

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
    uint64_t               started_us;
    uint64_t               deadline_us;
    uint8_t                pump_work;
    rtmp_deadline_t     deadline : 8;
    rtmp_close_origin_t draining_from : 8;
    bool                independent_pump : 1;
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
    wtimerDeleteAndClear(&ls->timer);
    ls->deadline    = kRtmpNoDeadline;
    ls->deadline_us = 0;
}

static void rtmpCancelWakeups(rtmp_lstate_t *ls)
{
    tunnelCancelFeedback(&ls->pump_feedback);
    tunnelCancelFeedback(&ls->wire_ready);
    tunnelCancelFeedback(&ls->plain_ready);
    if (wloopDeferPending(&ls->pump_deferred))
        discard wloopDeferCancel(ls->loop, &ls->pump_deferred);
    rtmpCancelDeadline(ls);
}

static void rtmpDestroyLine(tunnel_t *t, line_t *l)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    rtmpCancelWakeups(ls);
    if (ls->session != NULL)
        rtmpSessionDestroy(ls->session);
    lineZeroState(ls, sizeof(*ls));
}

/* An independent pump has no active slot. Same-direction input can
 * enter it inline and close locally on a session limit failure. */
static bool pumpStopped(tunnel_t *t, line_t *l, bool independent)
{
    return independent && ! lineCanStartWork(l, t);
}

static void rtmpClose(tunnel_t *t, line_t *l, rtmp_close_origin_t origin)
{
    if (origin == kRtmpCloseLocal)
    {
        tunnelCloseFrom(t, l, rtmpDestroyLine);
        return;
    }
    const rtmp_lstate_t *ls            = lineGetState(l, t);
    bool                 next_admitted = ls->next_admitted;
    rtmpDestroyLine(t, l);
    if (origin == kRtmpCloseFromNext)
        tunnelPrevDownstreamFinish(t, l);
    else if (next_admitted)
        tunnelNextUpstreamFinish(t, l);
}

static void rtmpFail(tunnel_t *t, line_t *l, const char *reason)
{
    LOGW("%s: %s", tunnelGetNode(t)->type, reason);
    const rtmp_lstate_t *ls = lineGetState(l, t);
    rtmpClose(t, l, ls->draining_from == kRtmpOpen ? kRtmpCloseLocal : ls->draining_from);
}

static void rtmpTimeout(rtmp_lstate_t *ls)
{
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
    if (lineCanStartWork(ls->line, ls->tunnel))
        rtmpTimeout(ls);
}

static bool rtmpSetDeadline(rtmp_lstate_t *ls, rtmp_deadline_t deadline, uint32_t delay_ms)
{
    const uint64_t now = getHRTimeUs();
    /* During owner drain the synchronous pump checks the send deadline itself.
     * Finish releases any timer handle retained from normal dispatch. */
    if (deadline != kRtmpSendDeadline || ! wloopIsQuiescing(ls->loop))
    {
        if (ls->timer == NULL)
        {
            ls->timer = wtimerAddDeadline(ls->loop, rtmpDeadlineExpired, delay_ms);
            if (ls->timer == NULL)
            {
                return false;
            }
            weventSetUserData(ls->timer, ls);
        }
        else if (! wtimerReset(ls->timer, delay_ms))
        {
            return false;
        }
    }
    ls->deadline    = deadline;
    ls->deadline_us = now + (uint64_t) delay_ms * 1000U;
    return true;
}

/* The first credit stall opens carrier reads for ACKs through the blocked tail.
 * Only application wire progress refreshes the deadline. Clear both obligations
 * before a callback can synchronously refill an emptied queue. */
static bool rtmpUpdateSendDeadline(rtmp_lstate_t *ls, const rtmp_tstate_t *ts, bool sent_data)
{
    if (ls->deadline == kRtmpSendDeadline)
    {
        if (! sent_data)
            return true;
        if (! rtmpSessionHasTxTail(ls->session))
        {
            rtmpCancelDeadline(ls);
            return true;
        }
    }
    else if (! rtmpSessionNeedsSendCredit(ls->session))
    {
        return true;
    }
    return rtmpSetDeadline(ls, kRtmpSendDeadline, ts->settings.send_timeout_ms);
}

static bool rtmpPublishAppPressure(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, const rtmp_tstate_t *ts)
{
    if (ts->role == kRtmpServerRole && ! ls->next_admitted)
    {
        return false;
    }
    const bool received = ls->carrier_write_paused && ! ls->deferred_carrier_pause;
    const bool paused   = received || ls->defer_app_resume || rtmpSessionHasTxTail(ls->session);
    if (ls->application_read_paused == paused)
    {
        return false;
    }
    ls->application_read_paused = paused;
    ts->output->application_pressure(t, l, paused);
    return true;
}

static bool rtmpPublishCarrierPressure(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, const rtmp_tstate_t *ts)
{
    const size_t pending = rtmpSessionPendingRx(ls->session);
    ls->rx_high_water_reached =
        ls->rx_high_water_reached ? pending > RTMP_SESSION_LOW_WATER : pending >= RTMP_SESSION_HIGH_WATER;

    const bool reading_for_ack = ls->deadline == kRtmpSendDeadline;
    const bool delivering      = ls->carrier_read_paused && tunnelFeedbackPending(&ls->plain_ready);
    const bool paused          = (ls->rx_high_water_reached || ls->application_write_paused || delivering) &&
                        rtmpSessionIsActive(ls->session) && ! reading_for_ack;
    if (ls->carrier_read_paused == paused)
    {
        return false;
    }
    ls->carrier_read_paused = paused;
    ts->output->carrier_pressure(t, l, paused);
    return true;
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

    if (ls->draining_from != kRtmpOpen)
    {
        if (! tunnelNeighborPayloadFits(t, l, wire == (ts->role == kRtmpClientRole), buf))
        {
            bufferpoolReuseBuffer(pool, buf);
            rtmpClose(t, l, ls->draining_from);
            return false;
        }
    }
    else if (wire && ! rtmpUpdateSendDeadline(ls, ts, sent_application_data))
    {
        bufferpoolReuseBuffer(pool, buf);
        rtmpFail(t, l, "could not update the application output deadline");
        return false;
    }
    /* A last write can cause a reverse Pause. Keep the existing producer
     * hold until that feedback has had its turn. */
    if (sent_application_data && ! rtmpSessionHasTxTail(ls->session))
        ls->defer_app_resume = true;
    if (wire)
        ts->output->wire_payload(t, l, buf);
    else
        ts->output->application_payload(t, l, buf);
    return true;
}

/* Terminal input has a finite bound. A received Finish can still submit
 * complete application bytes before forwarding Finish. At an independent
 * EOF an earlier relay can finish this idle slot in the same direction. */
static void rtmpFinishOutput(tunnel_t *t, line_t *l, rtmp_close_origin_t origin, bool independent, bool wire)
{
    rtmp_lstate_t       *ls = lineGetState(l, t);
    const rtmp_tstate_t *ts = tunnelGetState(t);
    if (ls->draining_from != kRtmpOpen)
    {
        rtmpClose(t, l, origin);
        return;
    }
    ls->draining_from       = origin;
    rtmpCancelWakeups(ls);
    const bool upstream = wire == (ts->role == kRtmpClientRole);
    const bool ready    = ! wire || (rtmpSessionIsActive(ls->session) && ! ls->carrier_write_paused);
    while (ready && tunnelNeighborIsAttached(t, l, upstream) && ! tunnelNeighborPayloadBlocked(t, l, upstream))
    {
        const size_t length = wire ? rtmpSessionPeekWire(ls->session, false) : rtmpSessionPeekPlain(ls->session);
        if (length != 0)
        {
            if (! rtmpSend(t, l, ls, ts, wire, length) || pumpStopped(t, l, independent))
                return;
            continue;
        }
        if (wire)
        {
            /* A ready upload may still be waiting for its pump turn.
             * Never parse a fresh ACK or negotiate during Finish. */
            if (! rtmpSessionEncodeNext(ls->session, (uint32_t) ((getHRTimeUs() - ls->started_us) / 1000U)))
                break;
            continue;
        }
        bool progress;
        if (! rtmpSessionStepReceive(ls->session, &progress) || ! progress)
            break;
    }
    rtmpClose(t, l, origin);
}

static void rtmpPump(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, bool independent);
static void rtmpPumpDeferred(void *userdata);

static void rtmpYield(rtmp_lstate_t *ls)
{
    ls->independent_pump = false;
    /* Quiescence can cancel or refuse this wake. The borrowed slot and
     * its bounded receive batch remain available to carrier Finish. */
    discard wloopDefer(ls->loop, &ls->pump_deferred, rtmpPumpDeferred, ls);
}

static void rtmpPumpAfterFeedback(void *userdata)
{
    rtmp_lstate_t *ls = userdata;
    tunnel_t      *t  = ls->tunnel;
    line_t        *l  = ls->line;
    if (! lineCanStartWork(l, t))
        return;
    if (! tunnelFeedbackPending(&ls->wire_ready))
        ls->defer_app_resume = false;
    rtmpPump(t, l, ls, true);
}

/* A parked delivery can outlive runnable feedback. Keep processing
 * reverse data and control while this direction waits for its turn. */
static void rtmpTrackHandoff(rtmp_lstate_t *ls, const rtmp_tstate_t *ts, bool wire)
{
    const bool upstream = wire == (ts->role == kRtmpClientRole);
    if (tunnelDeliveryPending(ls->line, upstream))
    {
        tunnel_feedback_wait_t *ready   = wire ? &ls->wire_ready : &ls->plain_ready;
        const bool         waiting = tunnelAfterPayload(ls->line, upstream, ready, rtmpPumpAfterFeedback, ls);
        discard            waiting;
    }
}

static void rtmpWaitForFeedback(rtmp_lstate_t *ls)
{
    ls->independent_pump = false;
    /* A reverse refill and its Pause can span a dispatch quantum. Keep
     * the same work budget until the pump actually yields to the loop. */
    const bool waiting = tunnelAfterFeedback(ls->line, &ls->pump_feedback, rtmpPumpAfterFeedback, ls);
    discard    waiting;
}

static void rtmpPumpDeferred(void *userdata)
{
    rtmp_lstate_t *ls = userdata;
    ls->pump_work     = 0;
    rtmpWaitForFeedback(ls);
}

static bool rtmpPumpPending(const rtmp_lstate_t *ls)
{
    return ls->independent_pump || wloopDeferPending(&ls->pump_deferred) || tunnelFeedbackPending(&ls->pump_feedback);
}

static void rtmpPressureChanged(rtmp_lstate_t *ls, bool paused)
{
    /* A Resume can be revoked in this same worker callback. During
     * owner drain there is no future wake to check a send deadline. */
    if (! paused && ! rtmpPumpPending(ls) && ! wloopIsQuiescing(ls->loop))
        rtmpPumpDeferred(ls);
    else
        rtmpPump(ls->tunnel, ls->line, ls, false);
}

static bool rtmpAcceptPublication(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, const rtmp_tstate_t *ts, bool independent)
{
    if (! ls->next_admitted)
    {
        ls->next_admitted = true;
        tunnelNextUpstreamInit(t, l);
        if (pumpStopped(t, l, independent))
            return false;
    }
    /* A delayed Init still owes its ordered delivery. Do not
     * accept a publication whose service retired from inside Init. */
    if (! tunnelNeighborIsAttached(t, l, true))
    {
        rtmpYield(ls);
        return false;
    }
    ls->deferred_carrier_pause = false;
    if (rtmpPublishAppPressure(t, l, ls, ts))
    {
        if (pumpStopped(t, l, independent))
            return false;
        if (! tunnelNeighborIsAttached(t, l, true))
        {
            rtmpYield(ls);
            return false;
        }
    }

    /* The backend may need application bytes to establish its transport. */
    if (! rtmpSessionAccept(ls->session))
    {
        rtmpFail(t, l, "could not queue publication acceptance");
        return false;
    }
    return true;
}

static void rtmpPump(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, bool independent)
{
    const rtmp_tstate_t *ts = tunnelGetState(t);
    if (rtmpPumpPending(ls))
    {
        /* More input can arrive while a batch awaits feedback. Hold a
         * growing producer now. Only the pump can consume the backlog. */
        if (! ls->application_read_paused)
            rtmpPublishAppPressure(t, l, ls, ts);
        if (rtmpSessionPendingRx(ls->session) >= RTMP_SESSION_HIGH_WATER && ! ls->carrier_read_paused)
            rtmpPublishCarrierPressure(t, l, ls, ts);
        return;
    }
    ls->independent_pump = independent;
    if (! independent)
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
        {
            rtmpCancelDeadline(ls);
        }
        if (rtmpPublishAppPressure(t, l, ls, ts) && pumpStopped(t, l, independent))
            return;
        if (rtmpPublishCarrierPressure(t, l, ls, ts) && pumpStopped(t, l, independent))
            return;
        if (independent && ! tunnelDispatchCanStartBatch(l))
        {
            rtmpWaitForFeedback(ls);
            return;
        }

        ++ls->pump_work;
        if (rtmpSessionPublishPending(ls->session))
        {
            if (! rtmpAcceptPublication(t, l, ls, ts, independent))
                return;
            continue;
        }

        const size_t wire =
            tunnelFeedbackPending(&ls->wire_ready) ? 0 : rtmpSessionPeekWire(ls->session, ls->carrier_write_paused);
        if (wire != 0)
        {
            if (! rtmpSend(t, l, ls, ts, true, wire) || pumpStopped(t, l, independent))
                return;
            rtmpTrackHandoff(ls, ts, true);
            if (ls->defer_app_resume && ! tunnelFeedbackPending(&ls->wire_ready) && tunnelDispatchCanStartBatch(l))
                ls->defer_app_resume = false;
            if (ls->defer_app_resume && ! wloopIsQuiescing(ls->loop))
            {
                if (independent)
                    rtmpWaitForFeedback(ls);
                else
                    rtmpYield(ls);
                return;
            }
            continue;
        }

        /* Continue parsing control traffic while retaining the consumer's
         * decoded bytes in the bounded receive queue until it resumes. */
        const size_t plain = ls->application_write_paused || tunnelFeedbackPending(&ls->plain_ready)
                                 ? 0
                                 : rtmpSessionPeekPlain(ls->session);
        if (plain != 0)
        {
            if (! rtmpSend(t, l, ls, ts, false, plain) || pumpStopped(t, l, independent))
                return;
            rtmpTrackHandoff(ls, ts, false);
            /* The consumer can Pause on this exact record. At a flow
             * boundary its signal is queued, even if delivery ran inline. */
            if ((rtmpSessionPendingRx(ls->session) != 0 || ls->rx_high_water_reached) &&
                ! tunnelDispatchCanStartBatch(l))
            {
                if (independent)
                    rtmpWaitForFeedback(ls);
                else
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
        /* Settle terminal input and credit stalls even on the last step of this turn. */
        if (rtmpSessionPeerClosed(ls->session))
        {
            rtmpFinishOutput(t, l, kRtmpCloseLocal, independent, false);
            return;
        }
        if (! rtmpUpdateSendDeadline(ls, ts, false))
        {
            rtmpFail(t, l, "could not arm the application output deadline");
            return;
        }
        if (! progress)
        {
            ls->independent_pump = false;
            return;
        }
    }
    /* The last step may have opened or closed the ACK read window. The
     * loop polls before deferred callbacks run, so publish that change now. */
    if (! rtmpPublishCarrierPressure(t, l, ls, ts) || ! pumpStopped(t, l, independent))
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
        tunnelCloseFrom(t, l, NULL);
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
        rtmpFail(t, l, "could not initialize the RTMP session");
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
        rtmpPump(t, l, ls, false);
    else
        rtmpFail(t, l, "could not start the RTMP handshake");
}

void rtmpNextEstablished(tunnel_t *t, line_t *l)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    assert(ls->session != NULL && ls->next_admitted);
    if (ls->draining_from != kRtmpOpen)
    {
        return;
    }

    tunnelPrevDownstreamEst(t, l);
}

static bool rtmpCanAcceptInput(const rtmp_lstate_t *ls)
{
    return ls->session != NULL && ls->draining_from == kRtmpOpen;
}

static void rtmpQueuePayload(tunnel_t *t, line_t *l, sbuf_t *buf, bool application)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    if (! rtmpCanAcceptInput(ls))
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
    rtmpPump(t, l, ls, false);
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
    rtmpPressureChanged(ls, paused);
}

void rtmpSetCarrierPaused(tunnel_t *t, line_t *l, bool paused)
{
    const rtmp_tstate_t *ts = tunnelGetState(t);
    rtmp_lstate_t       *ls = lineGetState(l, t);
    if (! rtmpCanAcceptInput(ls))
        return;
    ls->carrier_write_paused   = paused;
    ls->deferred_carrier_pause = ts->role == kRtmpServerRole && paused && ! ls->next_admitted;
    rtmpPressureChanged(ls, paused);
}

void rtmpApplicationFinish(tunnel_t *t, line_t *l, rtmp_close_origin_t origin)
{
    rtmpFinishOutput(t, l, origin, false, true);
}

void rtmpCarrierFinish(tunnel_t *t, line_t *l, rtmp_close_origin_t origin)
{
    rtmpFinishOutput(t, l, origin, false, false);
}

tunnel_t *rtmpTunnelCreate(node_t *node, const rtmp_settings_t *settings, rtmp_role_t role, const rtmp_output_t *output)
{
    assert(node != NULL && settings != NULL && output != NULL);
    tunnel_t *t = tunnelCreate(node, sizeof(rtmp_tstate_t), sizeof(rtmp_lstate_t));
    if (t != NULL)
    {
        rtmp_tstate_t *ts = tunnelGetState(t);
        *ts               = (rtmp_tstate_t) {.settings = *settings, .role = role, .output = output};
    }
    return t;
}
