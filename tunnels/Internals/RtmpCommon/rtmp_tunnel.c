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
    rtmp_session_t     *session;
    line_t             *line;
    tunnel_t           *tunnel;
    wloop_t            *loop;
    wtimer_t           *timer;
    wloop_deferred_t    pump_deferred;
    uint64_t            started_us;
    uint64_t            deadline_us;
    rtmp_deadline_t     deadline : 8;
    rtmp_close_origin_t draining_from : 8;
    bool                pumping : 1;
    bool                next_admitted : 1;

    /* Pressure on application input, toward the carrier. */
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
    if (wloopDeferPending(&ls->pump_deferred))
        discard wloopDeferCancel(ls->loop, &ls->pump_deferred);
    rtmpCancelDeadline(ls);
}

static void rtmpClose(tunnel_t *t, line_t *l, rtmp_close_origin_t origin)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    const bool     finish_next =
        origin != kRtmpCloseFromNext && ls->draining_from != kRtmpCloseFromNext && ls->next_admitted;
    const bool finish_prev = origin != kRtmpCloseFromPrev && ls->draining_from != kRtmpCloseFromPrev;

    lineRef(l);
    /* The borrowed line keeps this embedded record alive until Finish. */
    rtmpCancelWakeups(ls);
    if (ls->session != NULL)
    {
        rtmpSessionDestroy(ls->session);
    }
    lineZeroState(ls, sizeof(*ls));

    if (finish_next)
    {
        tunnelNextUpStreamFinish(t, l);
    }
    if (finish_prev && lineIsAlive(l))
    {
        tunnelPrevDownStreamFinish(t, l);
    }
    lineUnref(l);
}

static void rtmpFail(tunnel_t *t, line_t *l, const char *reason)
{
    LOGW("%s: %s", tunnelGetNode(t)->type, reason);
    rtmpClose(t, l, kRtmpCloseLocal);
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

/* Dispatch callers retain the exact line while checking this predicate. */
static bool rtmpLineIsLive(const rtmp_lstate_t *ls, line_t *l)
{
    return lineIsAlive(l) && ls->session != NULL;
}

static bool rtmpPublishAppPressure(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, const rtmp_tstate_t *ts)
{
    if (ts->role == kRtmpServerRole && ! ls->next_admitted)
    {
        return true;
    }
    const bool received = ls->carrier_write_paused && ! ls->deferred_carrier_pause;
    const bool paused   = received || rtmpSessionHasTxTail(ls->session);
    if (ls->application_read_paused == paused)
    {
        return true;
    }
    ls->application_read_paused = paused;
    ts->output->application_pressure(t, l, paused);
    return rtmpLineIsLive(ls, l);
}

static bool rtmpPublishCarrierPressure(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, const rtmp_tstate_t *ts)
{
    const size_t pending = rtmpSessionPendingRx(ls->session);
    ls->rx_high_water_reached =
        ls->rx_high_water_reached ? pending > RTMP_SESSION_LOW_WATER : pending >= RTMP_SESSION_HIGH_WATER;

    const bool reading_for_ack = ls->deadline == kRtmpSendDeadline;
    const bool paused          = (ls->rx_high_water_reached || ls->application_write_paused) &&
                        rtmpSessionIsActive(ls->session) && ! reading_for_ack;
    if (ls->carrier_read_paused == paused)
    {
        return true;
    }
    ls->carrier_read_paused = paused;
    ts->output->carrier_pressure(t, l, paused);
    return rtmpLineIsLive(ls, l);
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
    if (wire)
        ts->output->wire_payload(t, l, buf);
    else
        ts->output->application_payload(t, l, buf);
    return rtmpLineIsLive(ls, l);
}

/* Finish the finite accepted receive batch before notifying the application.
 * Reject reentrant input before any handoff; nested Finish may retire the
 * session. The receive-only parser never writes or resumes a finished carrier. */
static void rtmpFinishReceive(tunnel_t *t, line_t *l, rtmp_close_origin_t origin)
{
    rtmp_lstate_t       *ls = lineGetState(l, t);
    const rtmp_tstate_t *ts = tunnelGetState(t);
    lineRef(l);
    ls->draining_from = origin;
    rtmpCancelWakeups(ls);
    for (;;)
    {
        const size_t length = rtmpSessionPeekPlain(ls->session);
        if (length != 0)
        {
            if (! rtmpSend(t, l, ls, ts, false, length))
            {
                lineUnref(l);
                return;
            }
            continue;
        }
        bool progress;
        if (! rtmpSessionStepReceive(ls->session, &progress) || ! progress)
            break;
    }
    rtmpClose(t, l, origin);
    lineUnref(l);
}

static bool rtmpAcceptPublication(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, const rtmp_tstate_t *ts)
{
    ls->next_admitted = true;
    tunnelNextUpStreamInit(t, l);
    if (! rtmpLineIsLive(ls, l))
        return false;

    ls->deferred_carrier_pause = false;
    if (! rtmpPublishAppPressure(t, l, ls, ts))
        return false;

    /* The backend may need application bytes to establish its transport. */
    if (! rtmpSessionAccept(ls->session))
    {
        rtmpFail(t, l, "could not queue publication acceptance");
        return false;
    }
    return true;
}

static void rtmpPump(tunnel_t *t, line_t *l, rtmp_lstate_t *ls);

static void rtmpPumpDeferred(void *userdata)
{
    rtmp_lstate_t *ls = userdata;
    rtmpPump(ls->tunnel, ls->line, ls);
}

static void rtmpPump(tunnel_t *t, line_t *l, rtmp_lstate_t *ls)
{
    const rtmp_tstate_t *ts = tunnelGetState(t);
    if (ls->pumping || wloopDeferPending(&ls->pump_deferred))
    {
        /* A nested or newly queued payload leaves the current continuation
         * in charge. Publish its producer hold before returning. */
        lineRef(l);
        discard rtmpPublishAppPressure(t, l, ls, ts);
        lineUnref(l);
        return;
    }

    lineRef(l);
    ls->pumping   = true;
    unsigned work = 0;
    /* Output and Resume callbacks can synchronously refill the session. Bound
     * this turn even when its memory usage stays below the session limits. */
    for (; work < kRtmpPumpWorkLimit; ++work)
    {
        const uint64_t now = getHRTimeUs();
        if (ls->deadline != kRtmpNoDeadline && now >= ls->deadline_us)
        {
            rtmpTimeout(ls);
            goto done;
        }
        if (ls->deadline == kRtmpSetupDeadline && rtmpSessionIsActive(ls->session))
        {
            rtmpCancelDeadline(ls);
        }
        if (! rtmpPublishAppPressure(t, l, ls, ts) || ! rtmpPublishCarrierPressure(t, l, ls, ts))
        {
            goto done;
        }

        if (rtmpSessionPublishPending(ls->session))
        {
            if (! rtmpAcceptPublication(t, l, ls, ts))
                goto done;
            continue;
        }

        const size_t wire = rtmpSessionPeekWire(ls->session);
        if (wire != 0)
        {
            if (! rtmpSend(t, l, ls, ts, true, wire))
            {
                goto done;
            }
            continue;
        }

        /* Continue parsing control traffic while retaining the consumer's
         * decoded bytes in the bounded receive queue until it resumes. */
        const size_t plain = ls->application_write_paused ? 0 : rtmpSessionPeekPlain(ls->session);
        if (plain != 0)
        {
            if (! rtmpSend(t, l, ls, ts, false, plain))
            {
                goto done;
            }
            continue;
        }

        bool progress = false;
        if (! rtmpSessionStep(ls->session, (uint32_t) ((now - ls->started_us) / 1000U), &progress))
        {
            rtmpFail(t, l, "RTMP protocol or session limit failure");
            goto done;
        }
        /* Settle terminal input and credit stalls even on the last step of this turn. */
        if (rtmpSessionPeerClosed(ls->session))
        {
            rtmpFinishReceive(t, l, kRtmpCloseLocal);
            goto done;
        }
        if (! rtmpUpdateSendDeadline(ls, ts, false))
        {
            rtmpFail(t, l, "could not arm the application output deadline");
            goto done;
        }
        if (! progress)
            break;
    }
    if (work == kRtmpPumpWorkLimit)
    {
        /* The last step may have opened or closed the ACK read window. The
         * loop polls before deferred callbacks run, so publish that change now. */
        if (! rtmpPublishCarrierPressure(t, l, ls, ts))
            goto done;
        /* Quiescence may cancel or refuse the continuation. Keep the borrowed
         * session and its accepted input for synchronous carrier Finish. */
        discard wloopDefer(ls->loop, &ls->pump_deferred, rtmpPumpDeferred, ls);
    }
    ls->pumping = false;
done:
    lineUnref(l);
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
        tunnelPrevDownStreamFinish(t, l);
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
    lineRef(l);
    ls->pumping       = true;
    ls->next_admitted = true;
    tunnelNextUpStreamInit(t, l);
    if (rtmpLineIsLive(ls, l))
    {
        ls->pumping = false;
        if (rtmpSessionStart(ls->session))
            rtmpPump(t, l, ls);
        else
            rtmpFail(t, l, "could not start the RTMP handshake");
    }
    lineUnref(l);
}

void rtmpNextEstablished(tunnel_t *t, line_t *l)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    assert(ls->session != NULL && ls->next_admitted);
    if (ls->draining_from != kRtmpOpen)
    {
        return;
    }

    tunnelPrevDownStreamEst(t, l);
}

static bool rtmpCanAcceptInput(const rtmp_lstate_t *ls)
{
    return ls->session != NULL && ls->draining_from == kRtmpOpen;
}

static bool rtmpAdmitPayload(line_t *l, const rtmp_lstate_t *ls, sbuf_t *buf)
{
    if (! rtmpCanAcceptInput(ls))
    {
        lineReuseBuffer(l, buf);
        return false;
    }
    return true;
}

typedef bool (*rtmp_queue_input_fn)(rtmp_session_t *session, const uint8_t *bytes, size_t length);

static void rtmpQueuePayload(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, sbuf_t *buf, rtmp_queue_input_fn enqueue)
{
    if (sbufIsSplice(buf))
    {
        lineReuseBuffer(l, buf);
        rtmpFail(t, l, "received a nonresident buffer");
        return;
    }
    const bool queued = enqueue(ls->session, sbufGetRawPtr(buf), sbufGetLength(buf));
    lineReuseBuffer(l, buf);
    if (! queued)
    {
        rtmpFail(t, l, "pending stream input exceeded its limit");
        return;
    }
    rtmpPump(t, l, ls);
}

void rtmpSubmitApplication(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    if (! rtmpAdmitPayload(l, ls, buf))
        return;
    assert(((const rtmp_tstate_t *) tunnelGetState(t))->role == kRtmpClientRole || ls->next_admitted);
    rtmpQueuePayload(t, l, ls, buf, rtmpSessionQueuePlain);
}

void rtmpSubmitCarrier(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    if (! rtmpAdmitPayload(l, ls, buf))
        return;
    assert(((const rtmp_tstate_t *) tunnelGetState(t))->role == kRtmpServerRole || ls->next_admitted);
    rtmpQueuePayload(t, l, ls, buf, rtmpSessionQueueCarrier);
}

void rtmpSetApplicationPaused(tunnel_t *t, line_t *l, bool paused)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    if (! rtmpCanAcceptInput(ls))
        return;
    ls->application_write_paused = paused;
    rtmpPump(t, l, ls);
}

void rtmpSetCarrierPaused(tunnel_t *t, line_t *l, bool paused)
{
    const rtmp_tstate_t *ts = tunnelGetState(t);
    rtmp_lstate_t       *ls = lineGetState(l, t);
    if (! rtmpCanAcceptInput(ls))
        return;
    ls->carrier_write_paused   = paused;
    ls->deferred_carrier_pause = ts->role == kRtmpServerRole && paused && ! ls->next_admitted;
    rtmpPump(t, l, ls);
}

/* rtmpClose clears the slot before notifying next, then prev. Only prev can
 * still send its first Finish once the slot has been cleared. */
void rtmpApplicationFinish(tunnel_t *t, line_t *l, rtmp_close_origin_t origin)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    if (ls->session == NULL && origin == kRtmpCloseFromPrev)
        return;
    assert(ls->session != NULL && (origin != kRtmpCloseFromNext || ls->next_admitted));
    rtmpClose(t, l, origin);
}

void rtmpCarrierFinish(tunnel_t *t, line_t *l, rtmp_close_origin_t origin)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    if (ls->session == NULL && origin == kRtmpCloseFromPrev)
        return;
    assert(ls->session != NULL && (origin != kRtmpCloseFromNext || ls->next_admitted));
    if (ls->draining_from == kRtmpOpen)
    {
        rtmpFinishReceive(t, l, origin);
        return;
    }
    rtmpClose(t, l, origin);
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
