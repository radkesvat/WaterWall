#include "net/tunnel_dispatch.h"
#include "structure.h"
#include "tunnel_flow_advanced.h"

#include "loggers/network_logger.h"

static void streamtopacketsContinueInput(void *userdata);

static void streamtopacketsPauseReader(tunnel_t *t, line_t *l, line_t *packet_line, ipv4stream_input_t *input)
{
    // WW snapshots a datagram's carrier route. A separate packet route
    // must be captured in the parser FIFO before the next peer arrives.
    if (! lineHasPacketRoute(packet_line))
        tunnelHoldUpstreamInput(t, l);
    else if (! input->paused)
        tunnelHoldPressure(t, l, true);
    input->paused = true;
}

static void streamtopacketsDrainInput(tunnel_t *t, line_t *l, line_t *packet_line, streamtopackets_lstate_t *ls)
{
    streamtopackets_tstate_t *ts    = tunnelGetState(t);
    ipv4stream_input_t       *input = &ls->read_input;
    for (unsigned sent = 0; input->draining;)
    {
        sbuf_t    *packet  = input->ready;
        const bool resumed = packet != NULL;
        if (packet == NULL && ! streamtopacketsTryReadIPv4Packet(&ls->read_stream, &packet))
        {
            ipv4streamInputAdvance(input, &ls->read_stream);
            continue;
        }

        const bool ping = ts->sensitive_mode && streamtopacketsFrameMatchesFillByte(packet, kSensitivePingByte);
        // A sealed return leaves any selected writes for cleanup. Waiting for
        // them here would pin the reads ahead of Finish and prevent cleanup.
        const bool reply = ping && ! tunnelOutputSealed(t, l, false);
        if (resumed && reply && streamtopacketsWaitForWrite(t, l))
            return;
        input->ready = NULL;
        if (! resumed && ! ping && ! streamtopacketsValidatePacket(ts->packet_validation_level, packet, "upstream"))
        {
            lineReuseBuffer(l, packet);
            continue;
        }

        // Validated input establishes the epoch now. Its eventual handoff
        // must independently verify that no other source has since won.
        const uint64_t generation = streamtopacketsAuthorizeLine(t, l);
        if (generation == 0)
        {
            lineReuseBuffer(l, packet);
            bufferstreamEmpty(&ls->read_stream);
            ipv4streamInputReset(input);
            if (tunnelInputGated(t, l, true))
                tunnelHoldPressure(t, l, true);
            return;
        }

        if (sent == kIpv4StreamTurnPackets || ! tunnelDispatchCanStartBatch(l) ||
            (! ping && ! tunnelDispatchCanStartBatch(packet_line)) ||
            (reply && (bufferqueueGetEntryCount(&ls->writer.pending) != 0 || streamtopacketsWritePending(t, l))))
        {
            input->ready = packet;
            break;
        }

        ++sent;
        if (ping)
        {
            lineReuseBuffer(l, packet);
            if (reply)
                streamtopacketsSendSensitivePong(t, l);
        }
        else
            streamtopacketsForwardDecodedPacket(t, l, packet, generation);
    }

    if (! input->draining)
    {
        if (tunnelInputGated(t, l, true))
            tunnelHoldPressure(t, l, true);
        if (! input->paused || streamtopacketsPublishedGeneration(ts) != ls->source_generation)
            return;
        // A final packet can queue another read on this carrier.
        if (tunnelDispatchCanStartBatch(l) && tunnelDispatchCanStartBatch(packet_line))
        {
            input->paused = false;
            tunnelReleaseUpstreamInput(t, l);
            return;
        }
    }

    if (! ipv4streamInputDefer(input, &ls->read_stream, t, l, streamtopacketsContinueInput))
    {
        tunnelCloseFrom(t, l);
        return;
    }
    if (input->draining && (bufferstreamGetLength(&ls->read_stream) >= IP_HLEN || ipv4streamInputHasPending(input)))
        streamtopacketsPauseReader(t, l, packet_line, input);
}

static void streamtopacketsContinueInput(void *userdata)
{
    const ipv4stream_input_t *input = userdata;
    tunnel_t                 *t     = input->owner;
    line_t                   *l     = input->carrier;
    if (! tunnelDispatchAdmitCallback(l, t))
        return;

    // Reverse Finish waits for this deferred callback. A local close
    // exits immediately and cancels any future input continuation.
    line_t *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), lineGetWID(l));
    streamtopacketsDrainInput(t, l, packet_line, lineGetState(l, t));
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
    if (ls->read_input.ready && ! wloopDeferPending(&ls->read_input.wake))
        streamtopacketsContinueInput(&ls->read_input);
}

void streamtopacketsTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    streamtopackets_tstate_t       *ts          = tunnelGetState(t);
    streamtopackets_lstate_t       *line_ls     = lineGetState(l, t);
    line_t                         *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), lineGetWID(l));
    const ipv4stream_input_result_t admission   = ipv4streamInputAdmit(
        &line_ls->read_input, &line_ls->read_stream, buf, packet_line, ts->sensitive_mode ? l : NULL);
    if (admission == kIpv4StreamInputRejected)
    {
        const buffer_budget_cost_t usage           = bufferbudgetGetUsage(&line_ls->read_input.budget);
        const buffer_budget_cost_t limits          = bufferbudgetGetLimits(&line_ls->read_input.budget);
        const size_t               incoming_bytes  = sbufGetLength(buf);
        const size_t               incoming_charge = sbufGetQueueCharge(buf);
        LOGW("StreamToPackets: closing carrier: nested input refused: %s "
             "(retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%zu, retained_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu, limit_charge_bytes=%zu)",
             incoming_bytes > limits.bytes - usage.bytes      ? "byte budget exceeded"
             : incoming_charge > limits.charge - usage.charge ? "storage charge budget exceeded"
                                                              : "queue admission failed",
             usage.bytes,
             incoming_bytes,
             limits.bytes,
             usage.charge,
             incoming_charge,
             limits.charge);
        lineReuseBuffer(l, buf);
        tunnelCloseFrom(t, l);
        return;
    }
    if (admission == kIpv4StreamInputQueued)
    {
        ipv4stream_input_t *input = &line_ls->read_input;
        /* UDP Pause discards subsequent datagrams. Several small reads
         * can precede the first deferred source recheck. Use the existing
         * FIFO for that burst, leaving half of each limit for in-flight
         * input, including a full-size UDP datagram. Stream readers can
         * stop immediately without losing bytes. */
        if (addresscontextClassifyTransport(lineGetSourceAddressContext(l)) == kAddressContextTransportUdp)
        {
            const buffer_budget_cost_t used = bufferbudgetGetUsage(&input->budget);
            if (used.bytes < kIpv4StreamNestedBytes / 2 && used.charge < kIpv4StreamNestedCharge / 2)
                return;
        }
        streamtopacketsPauseReader(t, l, packet_line, input);
    }
    else if (admission == kIpv4StreamInputDrain)
        streamtopacketsDrainInput(t, l, packet_line, line_ls);
}
