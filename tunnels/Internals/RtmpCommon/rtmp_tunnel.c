#include "rtmp_tunnel.h"

#include "loggers/network_logger.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"

typedef struct rtmp_tstate_s
{
    rtmp_settings_t settings;
    session_side_t  upstream;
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
    tunnel_t      *owner;
    line_t        *line;
    session_side_t destination;
} rtmp_handoff_t;

typedef struct rtmp_lstate_s
{
    rtmp_session_t        *session;
    line_t                *line;
    tunnel_t              *tunnel;
    tunnel_wake_t          timer;
    tunnel_wake_t          pump_deferred;
    uint64_t               started_us;
    uint64_t               deadline_us;
    bool                   handoff[2];
    uint8_t                pump_work;
    rtmp_deadline_t        deadline : 8;
    bool                   finishing_application : 1;
    bool                   terminal_receive : 1;
    bool                   next_admitted : 1;

    /* Pressure on application input, toward the carrier. */
    bool defer_app_resume : 1;

    /* Pressure on carrier input, toward the application. */
    bool rx_high_water_reached : 1;
} rtmp_lstate_t;

static bool rtmpWireUpstream(const rtmp_lstate_t *ls)
{
    const rtmp_tstate_t *ts = tunnelGetState(ls->tunnel);
    return ts->upstream == kSessionCarrier;
}

static bool rtmpHasTxTail(const rtmp_lstate_t *ls)
{
    return rtmpSessionHasWireData(ls->session) || tunnelInputHasItem(ls->tunnel, ls->line, rtmpWireUpstream(ls));
}

static size_t rtmpPendingRx(const rtmp_lstate_t *ls)
{
    return rtmpSessionDecodedBytes(ls->session) + tunnelInputBytes(ls->tunnel, ls->line, ! rtmpWireUpstream(ls));
}

/* The session borrows a bounded prefix only for a synchronous codec call.
 * Transport ACKs must remain eligible even while application output waits. */
static bool rtmpReadCarrier(rtmp_lstate_t *ls, bool final, bool *progress)
{
    *progress     = false;
    const bool up = ! rtmpWireUpstream(ls);
    if (rtmpSessionPeerClosed(ls->session) || ! tunnelInputHasItem(ls->tunnel, ls->line, up))
        return ! final || rtmpSessionReceive(ls->session, NULL, 0, true);

    stream_input_t *stream = inputStream(tunnelInput(ls->tunnel, ls->line, up));
    const size_t    count  = min(streamAvailable(stream), RTMP_SESSION_INPUT_SLICE);
    const uint8_t  *bytes  = streamPeek(stream, count);
    if (! bytes || ! rtmpSessionReceive(ls->session, bytes, count, final))
        return false;
    streamConsume(stream, count);
    *progress = true;
    return true;
}

static bool rtmpStep(rtmp_lstate_t *ls, uint32_t elapsed_ms, bool *progress)
{
    if (! rtmpReadCarrier(ls, false, progress))
        return false;
    const size_t block = rtmpSessionWritableBlock(ls->session);
    const bool   up    = rtmpWireUpstream(ls);
    if (! block || ! tunnelInputHasItem(ls->tunnel, ls->line, up))
        return true;

    stream_input_t *stream = inputStream(tunnelInput(ls->tunnel, ls->line, up));
    const size_t    count  = min(streamAvailable(stream), block);
    const uint8_t  *bytes  = streamPeek(stream, count);
    if (! bytes || ! rtmpSessionEncode(ls->session, bytes, count, elapsed_ms))
        return false;
    streamConsume(stream, count);
    *progress = true;
    return true;
}

static void rtmpCancelDeadline(rtmp_lstate_t *ls)
{
    tunnelWakeCancel(&ls->timer);
    ls->deadline    = kRtmpNoDeadline;
    ls->deadline_us = 0;
}

static void rtmpCancelWakeups(rtmp_lstate_t *ls)
{
    tunnelWakeCancel(&ls->pump_deferred);
    rtmpCancelDeadline(ls);
}

static void rtmpDestroyLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard        reason;
    rtmp_lstate_t *ls = lineGetState(l, t);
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
    if (! tunnelStreamReaderGone(ls->tunnel, ls->line, rtmpWireUpstream(ls)))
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

static bool rtmpSetDeadline(rtmp_lstate_t *ls, rtmp_deadline_t deadline, uint32_t delay_ms)
{
    const uint64_t now = getHRTimeUs();
    if (tunnelWakePending(&ls->timer))
    {
        if (! tunnelTimerReset(&ls->timer, delay_ms))
            return false;
    }
    else if (! tunnelTimerArmDeadline(ls->tunnel, ls->line, &ls->timer, delay_ms, kTunnelWakeDrain, rtmpTimeout, ls))
        return false;
    ls->deadline    = deadline;
    ls->deadline_us = now + (uint64_t) delay_ms * 1000U;
    return true;
}

/* Reader loss or the last handoff can leave both edges sealed.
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
        // send queue. A new refill starts with fresh credit.
        if (! rtmpHasTxTail(ls) &&
            ! tunnelReceiverPayloadPending(ls->tunnel, ls->line, ts->upstream == kSessionCarrier))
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
static void rtmpPumpReady(rtmp_lstate_t *ls);

static void rtmpProtocolProgress(tunnel_t *t, line_t *line)
{
    rtmpPumpReady(lineGetState(line, t));
}

static bool rtmpPumpPending(const rtmp_lstate_t *ls)
{
    return tunnelNotifyPending(ls->tunnel, ls->line, true, kNotifyTurn | kNotifyInit) ||
           tunnelNotifyPending(ls->tunnel, ls->line, false, kNotifyTurn);
}

static bool rtmpWirePending(const rtmp_lstate_t *ls)
{
    return tunnelNotifyPending(ls->tunnel, ls->line, rtmpWireUpstream(ls), kNotifyGateOpen);
}

static void rtmpPublishAppPressure(tunnel_t *t, line_t *l, rtmp_lstate_t *ls)
{
    const bool upstream = rtmpWireUpstream(ls);
    const bool tail     = rtmpHasTxTail(ls);
    const bool paused   = tunnelConsumerPaused(t, l, upstream);
    // A held DATA tail needs its own wake. ACKs must remain writable
    // even while the application cannot produce another chunk.
    if (paused && (tail || tunnelInputHeld(t, l, upstream)) && tunnelCanSend(t, l, upstream) &&
        ! rtmpDrainCanceled(ls) && ! tunnelNotifyPressure(t, l, upstream, true))
        tunnelFailLine(t, l);
    // EOF can satisfy a gate notification while the adapter still owns
    // a final write. Leave the producer stopped until Finish arrives.
    if (ls->finishing_application || (! upstream && ! ls->next_admitted) || tunnelStreamReaderGone(t, l, upstream))
        return;

    if (ls->defer_app_resume || tail || (tunnelInputHeld(t, l, upstream) && (paused || rtmpWirePending(ls))))
        tunnelHoldInput(t, l, upstream);
    else if (tunnelInputHeld(t, l, upstream))
    {
        // A cooperative producer can refill immediately. Keep its writes
        // in this pump's work allowance until the next owner turn.
        tunnelReleaseInput(t, l, upstream);
        if (! rtmpDrainCanceled(ls) && ! tunnelRequestTurn(ls->tunnel, ls->line, upstream, true))
            tunnelFailLine(ls->tunnel, ls->line);
    }
}

static void rtmpPublishCarrierPressure(tunnel_t *t, line_t *l, rtmp_lstate_t *ls)
{
    const size_t pending = rtmpPendingRx(ls);
    ls->rx_high_water_reached =
        ls->rx_high_water_reached ? pending > RTMP_SESSION_LOW_WATER : pending >= RTMP_SESSION_HIGH_WATER;

    const bool upstream = ! rtmpWireUpstream(ls);
    const bool need_control =
        ! rtmpSessionIsActive(ls->session) || ls->finishing_application || ls->deadline == kRtmpSendDeadline;
    tunnelRequireControlInput(t, l, upstream, need_control);
    if (! need_control && ls->rx_high_water_reached)
        tunnelHoldPressure(t, l, upstream);
    else
        tunnelReleaseInput(t, l, upstream);
}

static delivery_result_t rtmpCommit(void *userdata)
{
    discard userdata;
    // The RTMP session already committed this complete chunk's wire credit.
    return kDeliveryAccept;
}

static void rtmpSettle(void *userdata, bool delivered)
{
    const rtmp_handoff_t *item = userdata;
    // WW holds the line. RTMP never becomes transparent, so the slot survives until retirement, even during Finish.
    if (! lineTunnelIsAttached(item->line, item->owner))
        return;
    rtmp_lstate_t *ls = lineGetState(item->line, item->owner);
    assert(ls->handoff[item->destination]);
    ls->handoff[item->destination] = false;
    const rtmp_tstate_t *ts        = tunnelGetState(item->owner);
    if (! delivered && tunnelCanSend(item->owner, item->line, item->destination == ts->upstream))
        tunnelFailLine(item->owner, item->line);
}

static bool rtmpSend(tunnel_t *t, line_t *l, rtmp_lstate_t *ls, const rtmp_tstate_t *ts, session_side_t destination,
                     size_t length)
{
    const bool     wire = destination == kSessionCarrier;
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
    /* A last write can cause a new consumer hold. Keep the existing producer
     * hold until that feedback has had its turn. */
    if (sent_application_data && ! rtmpHasTxTail(ls))
        ls->defer_app_resume = true;
    const bool upstream = destination == ts->upstream;
    if (ls->terminal_receive)
        return tunnelSubmitPayload(t, l, upstream, buf, NULL, NULL) != kTunnelPayloadRefused;

    // Only this handoff is a prerequisite. Waiting for all Payloads would
    // include requests parked at this writer's own input gate.
    assert(! ls->handoff[destination]);
    ls->handoff[destination]              = true;
    rtmp_handoff_t                  item  = {.owner = t, .line = l, .destination = destination};
    const tunnel_payload_delivery_t grant = {
        .context = &item, .context_size = sizeof(item), .commit = rtmpCommit, .settle = rtmpSettle};
    const tunnel_payload_result_t result = tunnelSubmitPayload(t, l, upstream, buf, NULL, &grant);
    if (result == kTunnelPayloadRefused)
        return false;
    if (result == kTunnelPayloadQueued || tunnelNeighborPayloadBlocked(t, l, upstream))
    {
        // A control chunk may cross an advisory hold. Its previous
        // handoff must still settle before the next wire submission.
        if (! rtmpDrainCanceled(ls) &&
            ! (wire ? tunnelNotifyGateOpen(t, l, upstream, true) : tunnelNotifyWritable(t, l, upstream, true)))
            tunnelFailLine(t, l);
    }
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
    const bool           upstream = ts->upstream == kSessionApplication;
    ls->terminal_receive          = true;
    const unsigned pending        = kNotifyTurn | kNotifyInit | kNotifyPressure | kNotifyGateOpen | kNotifyWritable;
    tunnelCancelNotify(ls->tunnel, ls->line, true, pending);
    tunnelCancelNotify(ls->tunnel, ls->line, false, pending);
    rtmpCancelWakeups(ls);
    while (tunnelCanSend(t, l, upstream))
    {
        const size_t length = rtmpSessionPeekPlain(ls->session);
        if (length)
        {
            if (! rtmpSend(t, l, ls, ts, kSessionApplication, length))
                break;
            continue;
        }
        bool progress;
        if (! rtmpReadCarrier(ls, true, &progress))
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
    rtmpPumpReady(ls);
}

static void rtmpYield(rtmp_lstate_t *ls)
{
    if (rtmpDrainCanceled(ls))
        return;
    if (! tunnelDefer(ls->tunnel, ls->line, &ls->pump_deferred, kTunnelWakeDrain, rtmpPumpNewTurn, ls))
        rtmpFail(ls->tunnel, ls->line, "pump continuation refused");
}

static void rtmpPumpReady(rtmp_lstate_t *ls)
{
    if (ls->defer_app_resume && ! rtmpWirePending(ls) && ! ls->handoff[kSessionCarrier] &&
        ! tunnelWakePending(&ls->pump_deferred))
    {
        const bool upstream = rtmpWireUpstream(ls);
        if (tunnelNeighborPayloadBlocked(ls->tunnel, ls->line, upstream))
        {
            if (! rtmpDrainCanceled(ls) && ! tunnelNotifyGateOpen(ls->tunnel, ls->line, upstream, true))
                tunnelFailLine(ls->tunnel, ls->line);
        }
        else
            ls->defer_app_resume = false;
    }
    rtmpPump(ls, true);
}

static bool rtmpAcceptPublication(tunnel_t *t, line_t *l, rtmp_lstate_t *ls)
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
        if (rtmpHasTxTail(ls) && tunnelCanSend(t, l, false))
            rtmpFail(t, l, "backend closed with pending data before publication");
        return false;
    }
    if (! tunnelNeighborIsAttached(t, l, true))
    {
        if (! rtmpDrainCanceled(ls) && ! tunnelNotifyInit(ls->tunnel, ls->line, true, true))
            tunnelFailLine(ls->tunnel, ls->line);
        return false;
    }
    rtmpPublishAppPressure(t, l, ls);
    if (! rtmpSessionAccept(ls->session))
    {
        rtmpFail(t, l, "could not queue publication acceptance");
        return false;
    }
    return true;
}

static void rtmpPump(rtmp_lstate_t *ls, bool continued)
{
    tunnel_t            *t             = ls->tunnel;
    line_t              *l             = ls->line;
    const rtmp_tstate_t *ts            = tunnelGetState(t);
    const bool           wire_upstream = ts->upstream == kSessionCarrier;
    if (tunnelWakePending(&ls->pump_deferred) || rtmpPumpPending(ls))
    {
        rtmpPublishAppPressure(t, l, ls);
        if (rtmpPendingRx(ls) >= RTMP_SESSION_HIGH_WATER)
            rtmpPublishCarrierPressure(t, l, ls);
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
        if (tunnelOutputSealed(t, l, ts->upstream == kSessionApplication))
            rtmpSessionDiscardDecoded(ls->session);
        if (ls->finishing_application && ! rtmpHasTxTail(ls) && ! ls->handoff[kSessionCarrier])
        {
            tunnelCompleteFinish(t, l);
            return;
        }
        rtmpPublishAppPressure(t, l, ls);
        rtmpPublishCarrierPressure(t, l, ls);
        if (rtmpPumpPending(ls))
            return;
        ++ls->pump_work;
        if (rtmpSessionPublishPending(ls->session))
        {
            if (! rtmpAcceptPublication(t, l, ls))
                return;
            continue;
        }
        // A carrier hold excludes application chunks. The peer may still
        // need handshake or ACK output in order to release that very hold.
        const size_t wire = rtmpWirePending(ls) || ls->handoff[kSessionCarrier]
                                ? 0
                                : rtmpSessionPeekWire(ls->session, tunnelConsumerPaused(t, l, wire_upstream));
        if (wire)
        {
            if (! rtmpSend(t, l, ls, ts, kSessionCarrier, wire))
                return;
            if (ls->defer_app_resume)
            {
                if (! continued)
                    rtmpYield(ls);
                else if (! rtmpDrainCanceled(ls) && ! tunnelNotifyGateOpen(ls->tunnel, ls->line, wire_upstream, true))
                    tunnelFailLine(ls->tunnel, ls->line);
                return;
            }
            continue;
        }
        if (rtmpSessionPeekPlain(ls->session) && tunnelConsumerPaused(t, l, ! wire_upstream) &&
            tunnelCanSend(t, l, ! wire_upstream) && ! rtmpDrainCanceled(ls) &&
            ! tunnelNotifyWritable(t, l, ! wire_upstream, true))
            tunnelFailLine(t, l);
        const size_t plain = tunnelConsumerPaused(t, l, ! wire_upstream) ||
                                     tunnelNotifyPending(t, l, ! wire_upstream, kNotifyWritable) ||
                                     ls->handoff[kSessionApplication]
                                 ? 0
                                 : rtmpSessionPeekPlain(ls->session);
        if (plain)
        {
            if (! rtmpSend(t, l, ls, ts, kSessionApplication, plain))
                return;
            if (! continued && (rtmpPendingRx(ls) != 0 || ls->rx_high_water_reached))
            {
                rtmpYield(ls);
                return;
            }
            continue;
        }
        bool progress = false;
        if (! rtmpStep(ls, (uint32_t) ((now - ls->started_us) / 1000U), &progress))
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
    rtmpPublishCarrierPressure(t, l, ls);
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

    *ls         = (rtmp_lstate_t) {.line = l, .tunnel = t, .started_us = getHRTimeUs()};
    ls->session = rtmpSessionCreate(ts->upstream == kSessionApplication,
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
    tunnelRequireControlInput(t, l, ts->upstream == kSessionApplication, true);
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

static void rtmpNextEstablished(tunnel_t *t, line_t *l)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    assert(ls->session != NULL && ls->next_admitted);
    if (ls->finishing_application || ls->terminal_receive)
    {
        return;
    }

    tunnelPrevDownstreamEst(t, l);
}

static input_result_t rtmpSubmitInput(tunnel_t *t, line_t *l, input_t *input, session_side_t source)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    if (! ls->session || ls->terminal_receive || (source == kSessionApplication && ls->finishing_application))
    {
        inputDrop(input);
        return kInputReady;
    }
    const rtmp_tstate_t *ts       = tunnelGetState(t);
    const bool           upstream = source != ts->upstream;
    assert(upstream || ls->next_admitted);
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    /* Both inputs are drainable. An incomplete RTMP message lives inside
     * the codec. Unread bytes here wait for the pump, credit or a writer. */
    tunnelSetInputDrainable(t, l, upstream, true);
    rtmpPump(ls, false);
    return kInputReady;
}

static input_result_t rtmpApplicationPayload(tunnel_t *t, line_t *l, input_t *input)
{
    return rtmpSubmitInput(t, l, input, kSessionApplication);
}

static input_result_t rtmpCarrierPayload(tunnel_t *t, line_t *l, input_t *input)
{
    return rtmpSubmitInput(t, l, input, kSessionCarrier);
}

static void rtmpApplicationFinish(tunnel_t *t, line_t *l)
{
    rtmp_lstate_t *ls = lineGetState(l, t);
    if (! rtmpHasTxTail(ls) && ! ls->handoff[kSessionCarrier])
        return;
    // Keep negotiation and ACK input available while the accepted upload
    // drains. The departed application can no longer consume responses.
    ls->finishing_application = true;
    const rtmp_tstate_t *ts   = tunnelGetState(t);
    tunnelCancelNotify(t, l, ts->upstream == kSessionCarrier, kNotifyPressure);
    tunnelCancelNotify(t, l, ts->upstream == kSessionApplication, kNotifyWritable);
    tunnelDeferFinish(t, l);
    rtmpPump(ls, false);
}

static void rtmpCarrierFinish(tunnel_t *t, line_t *l)
{
    rtmpFinishReceive(lineGetState(l, t), false);
}

tunnel_t *rtmpTunnelCreate(node_t *node, const rtmp_settings_t *settings, session_side_t upstream,
                           TunnelFlowRoutineInit init)
{
    assert(node != NULL && settings != NULL);
    tunnel_t *t = tunnelCreate(node, sizeof(rtmp_tstate_t), sizeof(rtmp_lstate_t));
    if (t != NULL)
    {
        t->fnInitU = init;
        t->fnEstD  = rtmpNextEstablished;
        sessionBindFlow(
            t, upstream, rtmpApplicationPayload, rtmpApplicationFinish, rtmpCarrierPayload, rtmpCarrierFinish);
        t->onProtocolProgress = rtmpProtocolProgress;
        t->onLineCleanup      = rtmpDestroyLine;
        rtmp_tstate_t *ts     = tunnelGetState(t);
        *ts                   = (rtmp_tstate_t) {.settings = *settings, .upstream = upstream};
    }
    return t;
}
