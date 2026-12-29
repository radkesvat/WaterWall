#include "net/tunnel_dispatch.h"
#include "structure.h"

#include "loggers/network_logger.h"

/* A packet handoff can queue a new carrier read or close it. Observe that
 * feedback before asking WW for the next turn on the normal line. */
static void packetstostreamContinueInput(void *userdata)
{
    tunnel_t                 *t           = userdata;
    line_t                   *packet_line = tunnelchainGetWorkerPacketLine(t->chain, getCurrentWorkerWID());
    packetstostream_lstate_t *ls          = lineGetState(packet_line, t);
    line_t                   *carrier     = ls->line;
    if (! carrier || ! tunnelDispatchAdmitCallback(carrier, t))
        return;

    if (tunnelDispatchCanStartBatch(packet_line) && tunnelDispatchCanStartBatch(carrier))
        tunnelResumeInput(t, carrier, false);
    else if (! wloopDefer(getCurrentWorkerLoop(), &ls->read_wake, packetstostreamContinueInput, t))
        tunnelFailLine(t, carrier);
}

static input_result_t packetstostreamRead(tunnel_t *t, line_t *l, input_t *input, bool finishing)
{
    line_t                   *packet_line = tunnelchainGetWorkerPacketLine(t->chain, lineGetWID(l));
    packetstostream_lstate_t *ls          = lineGetState(packet_line, t);
    packetstostream_tstate_t *ts          = tunnelGetState(t);
    assert(ls->line == l);

    buffer_pool_t  *pool   = lineGetBufferPool(l);
    stream_input_t *stream = ipv4streamBeginRead(input, &ls->record, pool);
    const bool      retry  = inputIsRetry(input);
    // Let reactions to the first cross-line handoff settle before expanding
    // a large read into a bounded batch of independent packet deliveries.
    const unsigned limit = finishing || retry ? kIpv4StreamTurnPackets : 1;
    unsigned       sent  = 0;
    for (unsigned i = 0; i < limit; ++i)
    {
        sbuf_t *packet = stream ? ipv4streamReadPacket(stream) : ipv4streamReadRecord(&ls->record, pool);
        if (! packet)
        {
            if (l->aborting)
                return kInputReady;
            if (finishing && stream && streamAvailable(stream))
                tunnelFailLine(t, l);
            if (! finishing && retry && sent)
                break;
            return kInputReady;
        }

        if (ts->sensitive_mode && packetstostreamFrameMatchesFillByte(packet, kSensitivePongByte))
        {
            const uint64_t now_us     = getHRTimeUs();
            const uint64_t elapsed_ms = ls->awaiting_pong ? (now_us - ls->ping_sent_at_us) / 1000U : 0;
            LOGD("PacketsToStream: received sensitive-mode pong after %llums (limit=%u ms)",
                 (unsigned long long) elapsed_ms,
                 (unsigned int) ts->tolerance_ms);
            lineReuseBuffer(l, packet);
            if (! finishing && ls->awaiting_pong && now_us >= ls->pong_deadline_us)
            {
                LOGW("PacketsToStream: resetting connection: sensitive-mode pong exceeded tolerance "
                     "(elapsed_ms=%llu, tolerance_ms=%u)",
                     (unsigned long long) elapsed_ms,
                     (unsigned) ts->tolerance_ms);
                packetstostreamCloseOutputLineAndScheduleRecreate(t, packet_line, ls);
                return kInputReady;
            }
            ls->awaiting_pong    = false;
            ls->ping_sent_at_us  = 0;
            ls->pong_deadline_us = 0;
        }
        else if (packetstostreamValidatePacket(ts->packet_validation_level, packet, "downstream"))
        {
            ++sent;
            tunnelPrevDownstreamPayload(t, packet_line, packet);
        }
        else
            lineReuseBuffer(l, packet);
    }

    // A retry can still owe feedback from the last packet. Otherwise
    // only a complete next packet justifies another TCP reader turn.
    const bool awaiting_feedback = ! finishing && retry && sent;
    if (! awaiting_feedback && ! ls->record && (! stream || ! ipv4streamNextLength(stream)))
    {
        if (finishing && ! l->aborting && stream && streamAvailable(stream))
            tunnelFailLine(t, l);
        return kInputReady;
    }

    if (! finishing && ! wloopDefer(getCurrentWorkerLoop(), &ls->read_wake, packetstostreamContinueInput, t))
    {
        tunnelFailLine(t, l);
        return kInputReady;
    }
    return kInputBlocked;
}

input_result_t packetstostreamTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    return packetstostreamRead(t, l, input, false);
}

void packetstostreamFinishRead(tunnel_t *t, line_t *l)
{
    line_t    *packet_line = tunnelchainGetWorkerPacketLine(t->chain, lineGetWID(l));
    const bool deferred    = tunnelFinishIsDeferred(t, l);
    // Finish can arrive before even the first packet is delivered. A carrier
    // turn alone says nothing about the previous batch on the packet line.
    if (tunnelDispatchHasRunnableEntries(packet_line) ||
        packetstostreamRead(t, l, tunnelInput(t, l, false), true) == kInputBlocked)
    {
        if (! deferred)
            tunnelDeferFinish(t, l);
        if (! tunnelNotifyIdle(t, packet_line, false, false))
            tunnelFailLine(t, l);
    }
    else if (deferred && ! l->aborting)
        tunnelCompleteFinish(t, l);
}
