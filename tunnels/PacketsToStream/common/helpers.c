#include "structure.h"
#include "tunnel_flow_advanced.h"

#include "Ipv4StreamCodec/codec.h"
#include "net/tunnel_dispatch.h"

#include "loggers/network_logger.h"

// Builds a self-contained, fully valid IPv4 heartbeat packet. Because the on-wire format is
// now a raw concatenation of IPv4 packets (no length prefix), control frames must themselves be
// valid IPv4 packets so the size-based extractor on the peer keeps its framing. The heartbeat is
// tagged with a reserved experimentation protocol number and a constant payload fill byte.
static sbuf_t *packetstostreamCreateHeartbeatPacket(line_t *packet_line, uint8_t fill_byte)
{
    buffer_pool_t *pool = lineGetBufferPool(packet_line);
    sbuf_t        *buf  = bufferpoolGetBestFit(pool, kHeartbeatPacketSize, bufferpoolGetLargeBufferPadding(pool));

    sbufSetLength(buf, kHeartbeatPacketSize);

    uint8_t *raw = sbufGetMutablePtr(buf);
    memoryZero(raw, IP_HLEN);

    struct ip_hdr *iphdr = (struct ip_hdr *) raw;
    IPH_VHL_SET(iphdr, 4, IP_HLEN / 4);
    IPH_LEN_SET(iphdr, lwip_htons((uint16_t) kHeartbeatPacketSize));
    IPH_TTL_SET(iphdr, 64);
    IPH_PROTO_SET(iphdr, kHeartbeatProtocol);
    IPH_CHKSUM_SET(iphdr, 0);
    IPH_CHKSUM_SET(iphdr, inet_chksum(iphdr, IP_HLEN));

    memorySet(raw + IP_HLEN, fill_byte, kSensitivePayloadSize);

    return buf;
}

/*
 * Reports the failure instead of requesting shutdown itself: the caller still
 * owns the heartbeat buffer it built for this ping, and that buffer must be
 * recycled before any shutdown request.
 */
static bool packetstostreamArmTimeoutTimer(tunnel_t *t, wid_t wid)
{
    packetstostream_tstate_t *ts         = tunnelGetState(t);
    wtimer_t                **timer_slot = &ts->worker_timeout_timers[wid];

    if (*timer_slot != NULL)
    {
        return wtimerReset(*timer_slot, ts->tolerance_ms);
    }

    *timer_slot = wtimerAddDeadline(getWorkerLoop(wid), packetstostreamTimeoutTimerCallback, ts->tolerance_ms);
    if (*timer_slot == NULL)
    {
        return false;
    }

    weventSetUserData(*timer_slot, t);
    return true;
}

static void packetstostreamDisarmTimeoutTimer(tunnel_t *t, wid_t wid)
{
    packetstostream_tstate_t *ts = tunnelGetState(t);

    if (ts->worker_timeout_timers == NULL)
    {
        return;
    }

    wtimer_t **timer_slot = &ts->worker_timeout_timers[wid];

    if (*timer_slot == NULL)
    {
        return;
    }

    weventSetUserData(*timer_slot, NULL);
    wtimerDelete(*timer_slot);
    *timer_slot = NULL;
}

typedef struct
{
    tunnel_t *tunnel;
    line_t   *packet_line;
    bool      created;
} packetstostream_ping_t;

static void packetstostreamSendSensitivePing(void *userdata)
{
    const packetstostream_ping_t *ping        = userdata;
    tunnel_t                     *t           = ping->tunnel;
    line_t                       *packet_line = ping->packet_line;
    packetstostream_lstate_t     *ls          = lineGetState(packet_line, t);
    packetstostream_tstate_t *ts  = tunnelGetState(t);
    sbuf_t                   *buf = packetstostreamCreateHeartbeatPacket(packet_line, kSensitivePingByte);

    if (! packetstostreamArmTimeoutTimer(t, lineGetWID(packet_line)))
    {
        /*
         * Category B: an unsupervised ping would leave this worker waiting for a
         * pong forever. The heartbeat has not been forwarded yet, so this frame
         * still owns it: recycle it, leave the timer slot NULL and the pong
         * state untouched, then request an orderly shutdown and return.
         */
        const wid_t wid = lineGetWID(packet_line);
        LOGF("PacketsToStream: failed to arm sensitive-mode timeout timer on worker %u", (unsigned int) wid);
        packetstostreamDisarmTimeoutTimer(t, wid);
        lineReuseBuffer(packet_line, buf);
        if (! requestProgramShutdown(1))
        {
            abortProgramNow(1);
        }
        return;
    }

    // Publish before the handoff so either a queued PONG or Finish can settle this wait.
    const uint64_t now_us = getHRTimeUs();
    ls->ping_sent_at_us   = now_us;
    ls->pong_deadline_us  = now_us + (uint64_t) ts->tolerance_ms * 1000U;
    ls->awaiting_pong     = true;

    tunnelNextUpstreamPayload(t, ls->line, buf);
    if (ping->created && ! ls->paused)
        packetstostreamResumePacketSource(t, packet_line, ls);
}

// Detects a heartbeat packet produced by packetstostreamCreateHeartbeatPacket / the peer's
// equivalent: a minimal IPv4 packet tagged with kHeartbeatProtocol whose payload is filled with
// fill_byte. Real traffic is extremely unlikely to collide with this signature.
bool packetstostreamFrameMatchesFillByte(const sbuf_t *packet, uint8_t fill_byte)
{
    if (sbufGetLength(packet) != kHeartbeatPacketSize)
    {
        return false;
    }

    const uint8_t *data = sbufGetRawPtr(packet);

    if ((data[0] >> 4) != 4 || (data[0] & 0x0FU) != (IP_HLEN / 4) || data[9] != kHeartbeatProtocol)
    {
        return false;
    }

    const uint8_t *payload = data + IP_HLEN;
    for (uint32_t i = 0; i < kSensitivePayloadSize; ++i)
    {
        if (payload[i] != fill_byte)
        {
            return false;
        }
    }

    return true;
}

_Static_assert((int) kPacketsToStreamPacketValidationNone == (int) kIpv4StreamValidationNone &&
                   (int) kPacketsToStreamPacketValidationLoose == (int) kIpv4StreamValidationLoose &&
                   (int) kPacketsToStreamPacketValidationHard == (int) kIpv4StreamValidationHard,
               "Node validation levels must match the shared IPv4 codec");

bool packetstostreamValidatePacket(packetstostream_packet_validation_level_t level, sbuf_t *packet,
                                   const char *direction)
{
    const ipv4stream_validation_level_t shared_level = (ipv4stream_validation_level_t) level;
    const char                         *reason       = ipv4streamValidatePacket(shared_level, packet);
    if (reason != NULL)
    {
        LOGW("PacketsToStream: dropping packet during %s packet validation (%s): %s",
             direction,
             ipv4streamValidationLevelName(shared_level),
             reason);
        return false;
    }
    return true;
}

bool packetstostreamIsForwardableIpv4Packet(const sbuf_t *packet)
{
    return ipv4streamIsForwardablePacket(packet);
}

void packetstostreamOpenOutputLine(tunnel_t *t, line_t *packet_line)
{
    packetstostream_lstate_t *ls = lineGetState(packet_line, t);
    bool                      created;
    discard                   packetstostreamEnsureOutputLine(t, packet_line, ls, &created);
    if (created && ! ls->paused)
        packetstostreamResumePacketSource(t, packet_line, ls);
}

static void recreateOutputLineTask(tunnel_t *t, line_t *packet_line)
{
    packetstostream_lstate_t *ls = lineGetState(packet_line, t);
    if (! ls->recreation_queued)
        return;

    ls->recreation_queued = false;
    packetstostreamOpenOutputLine(t, packet_line);
}

static void retryOutputLine(void *userdata)
{
    tunnel_t *t           = userdata;
    line_t   *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), getCurrentWorkerWID());
    packetstostreamOpenOutputLine(t, packet_line);
}

void packetstostreamScheduleRecreateOutputLine(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls)
{
    assert(lineIsOnCurrentWorker(packet_line));
    if (ls->recreation_queued || wloopDeferPending(&ls->recreate_retry) ||
        wloopIsQuiescing(getWorkerLoop(lineGetWID(packet_line))))
        return;

    /* Order replacement with packet deliveries in the worker-message FIFO. */
    ls->recreation_queued = true;
    if (lineScheduleTask(packet_line, recreateOutputLineTask, t, NULL) == kLineTaskSubmitRejectedSettled)
    {
        ls->recreation_queued = false;
        /* A paused producer may never send another packet. An intervening packet or
         * heartbeat can still create the replacement before this owner-local retry. */
        discard wloopDefer(getWorkerLoop(lineGetWID(packet_line)), &ls->recreate_retry, retryOutputLine, t);
    }
}

void packetstostreamResetOutputLineState(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls)
{
    // Carrier notifications retire with its slot. The packet line survives.
    tunnelCancelNotify(t, packet_line, true, kNotifyIdle);
    tunnelCancelNotify(t, packet_line, false, kNotifyIdle);
    ls->line             = NULL;
    ls->paused           = false;
    ls->awaiting_pong    = false;
    ls->ping_sent_at_us  = 0;
    ls->pong_deadline_us = 0;

    packetstostreamDisarmTimeoutTimer(t, lineGetWID(packet_line));

    if (ls->record)
    {
        lineReuseBuffer(packet_line, ls->record);
        ls->record = NULL;
    }
}

void packetstostreamRetireOutputLine(tunnel_t *t, line_t *stream_line, line_cleanup_reason_t reason)
{
    discard                   reason;
    line_t                   *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), lineGetWID(stream_line));
    packetstostream_lstate_t *ls          = lineGetState(packet_line, t);
    assert(ls->line == stream_line);
    packetstostreamResetOutputLineState(t, packet_line, ls);
    packetstostreamScheduleRecreateOutputLine(t, packet_line, ls);
}

void packetstostreamCloseOutputLineAndScheduleRecreate(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls)
{
    LOGW("PacketsToStream: closing output line and scheduling recreate, packet_line: %p, current stream_line: %p",
         packet_line,
         ls->line);
    if (ls->line != NULL)
    {
        tunnelCloseFrom(t, ls->line);
        return;
    }
    packetstostreamScheduleRecreateOutputLine(t, packet_line, ls);
}

/* A live carrier controls a separate packet source. Deliver packet
 * controls only when the carrier level still differs at the boundary. */
static void syncCarrierPressure(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls)
{
    line_t    *carrier = ls->line;
    const bool waiting = tunnelNotifyPressure(t, carrier, true, false);
    discard waiting;
    if (tunnelConsumerPaused(t, carrier, true))
    {
        tunnelCancelNotify(t, carrier, true, kNotifyDelivery);
        tunnelCancelNotify(t, packet_line, true, kNotifyIdle);
        if (! ls->paused)
        {
            ls->paused = true;
            tunnelPacketPrevDownstreamPause(t, packet_line);
        }
    }
    else if (ls->paused)
        packetstostreamResumePacketSource(t, packet_line, ls);
}

line_t *packetstostreamEnsureOutputLine(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls, bool *created)
{
    *created = false;

    if (ls->line != NULL)
    {
        return lineCanStartWork(ls->line, t) && tunnelCanSend(t, ls->line, true) ? ls->line : NULL;
    }

    /* A packet source can still deliver final bytes during drain. It may use
     * the existing stream, but cannot create another after its owner starts quiescing. */
    if (ls->recreation_queued || wloopIsQuiescing(getWorkerLoop(lineGetWID(packet_line))))
    {
        return NULL;
    }

    // A packet or heartbeat can replace the carrier before the fallback retry.
    discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->recreate_retry);
    ls->paused = false;

    line_t                         *new_line = lineCreateForTunnel(t, lineGetWID(packet_line));
    const packetstostream_tstate_t *ts       = tunnelGetState(t);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(new_line), ts->transport_offer);
    ls->line = new_line;

    if (! lineCallWithRef(new_line, tunnelNextUpstreamInit, t))
        return NULL;
    if (ls->line != new_line || ! tunnelCanSend(t, new_line, true))
        return NULL;
    syncCarrierPressure(t, packet_line, ls);
    if (ls->line != new_line)
        return NULL;
    *created = true;
    return new_line;
}

void packetstostreamResumePacketSource(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls)
{
    // Opening the carrier and crossing high water can happen in one
    // worker batch. Both owe the source the same single Resume.
    if (tunnelNotifyPending(t, packet_line, true, kNotifyIdle) ||
        tunnelNotifyPending(t, ls->line, true, kNotifyDelivery))
        return;

    // A packet-side Est can submit more carrier output. Settle both lines
    // and make the final decision on the packet source's own turn.
    const bool admitted = tunnelDeliveryPending(ls->line, true) ? tunnelNotifyDelivery(t, ls->line, true, false)
                                                                : tunnelNotifyIdle(t, packet_line, true, false);
    discard    admitted; // Worker Stop owns the still-paused source after quiescence.
}

void packetstostreamProgress(tunnel_t *t, line_t *line)
{
    if (tunnelNotified(t, line, false, kNotifyTurn))
    {
        packetstostreamFinishRead(t, line);
        return;
    }
    line_t                   *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), lineGetWID(line));
    packetstostream_lstate_t *ls          = lineGetState(packet_line, t);
    line_t                   *carrier     = ls->line;
    if (tunnelNotified(t, line, false, kNotifyIdle))
    {
        // The packet batch settled. Reopen the cursor on the carrier's own drain turn.
        assert(line == packet_line && carrier);
        if (! tunnelRequestTurn(t, carrier, false, true))
            tunnelFailLine(t, carrier);
        return;
    }
    if (! carrier || ! lineCanStartWork(carrier, t) || ! tunnelCanSend(t, carrier, true))
        return;

    if (tunnelNotified(t, line, true, kNotifyPressure) || tunnelConsumerPaused(t, carrier, true))
    {
        // Refresh the observed level. A release before the next pressure
        // notification must still wake the paused packet source.
        syncCarrierPressure(t, packet_line, ls);
        return;
    }
    if (line != packet_line || tunnelDeliveryPending(carrier, true))
    {
        packetstostreamResumePacketSource(t, packet_line, ls);
        return;
    }
    ls->paused = false;
    tunnelPacketPrevDownstreamResume(t, packet_line);
}

void packetstostreamHeartbeatTimerCallback(wtimer_t *timer)
{
    tunnel_t *t = weventGetUserdata(timer);
    assert(t != NULL);

    packetstostream_tstate_t *ts = tunnelGetState(t);
    discard                   ts;
    assert(ts->sensitive_mode);

    // The heartbeat timer is armed per worker on that worker's own loop.
    const wid_t wid = getLoopWorkerWID(weventGetLoop(timer));
    assert(ts->worker_timers != NULL && ts->worker_timers[wid] == timer);

    line_t *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), wid);
    assert(packet_line != NULL && lineIsAlive(packet_line));

    packetstostream_lstate_t *ls = lineGetState(packet_line, t);
    // A replacement may be waiting on its owner-local fallback wake.
    if ((! ls->line && ! wloopDeferPending(&ls->recreate_retry)) || ls->awaiting_pong)
    {
        return;
    }

    bool    created;
    line_t *stream_line = packetstostreamEnsureOutputLine(t, packet_line, ls, &created);
    if (stream_line == NULL)
    {
        return;
    }

    packetstostream_ping_t ping = {t, packet_line, created};
    discard                tunnelRunRoot(t, stream_line, packetstostreamSendSensitivePing, &ping);
}

static void packetstostreamCheckPong(void *userdata)
{
    wtimer_t                 *timer       = userdata;
    tunnel_t *t = weventGetUserdata(timer);
    packetstostream_tstate_t *ts = tunnelGetState(t);
    const wid_t wid = getLoopWorkerWID(weventGetLoop(timer));
    line_t                   *packet_line = tunnelchainGetWorkerPacketLine(t->chain, wid);
    packetstostream_lstate_t *ls          = lineGetState(packet_line, t);
    const uint64_t now_us = getHRTimeUs();
    if (now_us < ls->pong_deadline_us)
    {
        // The timer was armed before handoff. Round the remaining delay up to milliseconds.
        const uint32_t remaining_ms = (uint32_t) ((ls->pong_deadline_us - now_us + 999U) / 1000U);
        if (wtimerReset(timer, remaining_ms))
        {
            ts->worker_timeout_timers[wid] = timer;
            return;
        }

        // The dispatcher reclaims the detached one-shot after this callback.
        weventSetUserData(timer, NULL);
        ls->awaiting_pong    = false;
        ls->ping_sent_at_us  = 0;
        ls->pong_deadline_us = 0;
        return;
    }

    const uint64_t elapsed_ms      = (now_us - ls->ping_sent_at_us) / 1000U;

    LOGW("PacketsToStream: sensitive-mode ping timed out after %llums (limit=%u ms), resetting connection",
         (unsigned long long) elapsed_ms,
         (unsigned int) ts->tolerance_ms);
    packetstostreamCloseOutputLineAndScheduleRecreate(t, packet_line, ls);
}

void packetstostreamTimeoutTimerCallback(wtimer_t *timer)
{
    tunnel_t                 *t   = weventGetUserdata(timer);
    packetstostream_tstate_t *ts  = tunnelGetState(t);
    const wid_t               wid = getLoopWorkerWID(weventGetLoop(timer));
    assert(ts->worker_timeout_timers[wid] == timer);
    // Expiry consumes the packet worker's one-shot, including a stale
    // timeout or an expired carrier. Only a successful reset republishes it.
    ts->worker_timeout_timers[wid]        = NULL;
    line_t                   *packet_line = tunnelchainGetWorkerPacketLine(t->chain, wid);
    packetstostream_lstate_t *ls          = lineGetState(packet_line, t);
    if (ls->awaiting_pong)
        discard tunnelRunRoot(t, ls->line, packetstostreamCheckPong, timer);
}
