#include "net/tunnel_dispatch.h"
#include "structure.h"
#include "tunnel_flow_advanced.h"

static void streamtopacketsContinueInput(void *userdata);

/* A UDP listener drops arrivals under a producer hold. Park another
 * datagram in WW until the preceding packet has passed its ownership check,
 * without stopping that listener. A blocked TCP callback gates itself. */
static tunnel_readiness_t checkPacketCapacity(tunnel_t *t, line_t *l, const sbuf_t *buf, tunnel_payload_plan_t *plan)
{
    discard                         buf;
    discard                         plan;
    const streamtopackets_lstate_t *ls = lineGetState(l, t);
    return ls->read_input.ready || ls->read_input.record ? kPayloadBlocked : kPayloadReady;
}

static void parkPacket(tunnel_t *t, line_t *l, const tunnel_payload_plan_t *plan)
{
    // The pending packet already owns a publication or Pong wake.
    discard t;
    discard l;
    discard plan;
}

const tunnel_payload_admission_t streamtopacketsAdmission = {.check = checkPacketCapacity, .park = parkPacket};

static void schedulePublication(streamtopackets_lstate_t *ls)
{
    wloop_deferred_t *wake = &ls->read_input.wake;
    if (! wloopDeferPending(wake) && ! wloopDefer(getCurrentWorkerLoop(), wake, streamtopacketsContinueInput, ls))
        tunnelFailLine(ls->writer.owner, ls->writer.carrier);
}

/* Validation establishes ownership now. Only the packet about to cross
 * lines leaves the WW stream. Recheck that generation at publication. */
static bool preparePacket(streamtopackets_lstate_t *ls, stream_input_t *stream)
{
    tunnel_t                 *t    = ls->writer.owner;
    line_t                   *l    = ls->writer.carrier;
    streamtopackets_tstate_t *ts   = tunnelGetState(t);
    buffer_pool_t            *pool = lineGetBufferPool(l);
    for (unsigned i = 0; i < kIpv4StreamTurnPackets; ++i)
    {
        sbuf_t *packet = stream ? ipv4streamReadPacket(stream) : ipv4streamReadRecord(&ls->read_input.record, pool);
        if (! packet)
            return false;
        const bool ping = ts->sensitive_mode && streamtopacketsFrameMatchesFillByte(packet, kSensitivePingByte);
        if (! ping && ! streamtopacketsValidatePacket(ts->packet_validation_level, packet, "upstream"))
        {
            lineReuseBuffer(l, packet);
            continue;
        }
        if (! streamtopacketsAuthorizeLine(t, l))
        {
            // Evicted or stopping. This carrier cannot reclaim the source.
            lineReuseBuffer(l, packet);
            if (stream && streamAvailable(stream))
                streamConsume(stream, streamAvailable(stream));
            if (ls->read_input.record)
            {
                lineReuseBuffer(l, ls->read_input.record);
                ls->read_input.record = NULL;
            }
            return false;
        }
        ls->read_input.ready = packet;
        return true;
    }
    return stream ? ipv4streamNextLength(stream) != 0 : ls->read_input.record != NULL;
}

static void continueFinish(void *userdata)
{
    streamtopackets_lstate_t *ls = userdata;
    streamtopacketsFinishRead(ls->writer.owner, ls->writer.carrier);
}

void streamtopacketsFinishRead(tunnel_t *t, line_t *l)
{
    streamtopackets_lstate_t *ls       = lineGetState(l, t);
    const bool                deferred = tunnelFinishIsDeferred(t, l);
    stream_input_t *stream = ipv4streamBeginRead(tunnelInput(t, l, true), &ls->read_input.record, lineGetBufferPool(l));
    if (ls->read_input.ready || preparePacket(ls, stream))
    {
        if (! deferred)
            tunnelDeferFinish(t, l);
        if (! tunnelRetainDrain(t, l, &ls->read_input.drain))
        {
            tunnelFailLine(t, l);
            return;
        }
        schedulePublication(ls);
        return;
    }
    if (l->aborting)
        return;
    if (stream && streamAvailable(stream))
        tunnelFailLine(t, l);
    else if (deferred)
        tunnelCompleteFinish(t, l);
}

/* This independent wake can enter the packet line directly. A cross-line
 * queued call would leave a takeover window after the generation check. */
static void streamtopacketsContinueInput(void *userdata)
{
    streamtopackets_lstate_t *ls        = userdata;
    tunnel_t                 *t         = ls->writer.owner;
    line_t                   *l         = ls->writer.carrier;
    const bool                finishing = tunnelFinishIsDeferred(t, l);
    if (finishing ? ! tunnelDispatchHasTime(l) : ! tunnelDispatchAdmitCallback(l, t))
        return;

    streamtopackets_tstate_t *ts          = tunnelGetState(t);
    line_t                   *packet_line = tunnelchainGetWorkerPacketLine(t->chain, lineGetWID(l));
    for (unsigned i = 0; i < kIpv4StreamTurnPackets; ++i)
    {
        if (! ls->read_input.ready && ! preparePacket(ls, NULL))
            break;
        sbuf_t *packet = ls->read_input.ready;
        if (! packet || ! tunnelDispatchCanStartBatch(l) || ! tunnelDispatchCanStartBatch(packet_line))
        {
            schedulePublication(ls);
            return;
        }
        const bool ping  = ts->sensitive_mode && streamtopacketsFrameMatchesFillByte(packet, kSensitivePingByte);
        const bool reply = ping && ! tunnelOutputSealed(t, l, false);
        if (reply)
        {
            if (streamtopacketsWaitForWrite(t, l))
                return;
            if (bufferqueueGetEntryCount(&ls->writer.pending))
            {
                schedulePublication(ls);
                return;
            }
        }
        ls->read_input.ready = NULL;
        if (ping)
        {
            lineReuseBuffer(l, packet);
            if (reply)
                streamtopacketsSendSensitivePong(t, l);
        }
        else
            streamtopacketsForwardDecodedPacket(t, l, packet, ls->source_generation);
    }

    if (ls->read_input.record)
    {
        schedulePublication(ls);
        return;
    }
    if (finishing)
    {
        discard tunnelRunDrain(&ls->read_input.drain, continueFinish, ls);
        return;
    }
    if (tunnelInputAwaitingResume(t, l, true))
        tunnelResumeInput(t, l, true);
    else
        tunnelWakePayload(t, l, true);
}

void streamtopacketsProgress(tunnel_t *t, line_t *l)
{
    if (tunnelNotified(t, l, false, kNotifyPressure))
        streamtopacketsSyncSelection(t, l);
    if (! tunnelNotified(t, l, false, kNotifyGateOpen | kNotifyDelivery))
        return;

    // Selected returns and the reader's Pong share one carrier. Let
    // earlier returns go first and recheck the gate before the Pong.
    streamtopackets_lstate_t *ls = lineGetState(l, t);
    if (bufferqueueGetEntryCount(&ls->writer.pending) && ! wloopDeferPending(&ls->writer.wake))
        streamtopacketsDrainSelectedWrites(&ls->writer);
    if (ls->read_input.ready)
        schedulePublication(ls);
}

input_result_t streamtopacketsTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    streamtopackets_lstate_t *ls     = lineGetState(l, t);
    stream_input_t           *stream = ipv4streamBeginRead(input, &ls->read_input.record, lineGetBufferPool(l));
    if (! preparePacket(ls, stream))
        return kInputReady;

    schedulePublication(ls);
    return stream ? kInputBlocked : kInputReady;
}
