#include "net/tunnel_dispatch.h"
#include "structure.h"

#include "loggers/network_logger.h"

static void packetstostreamContinueInput(void *userdata);

static void packetstostreamDrainInput(tunnel_t *t, line_t *l, line_t *packet_line, packetstostream_lstate_t *ls,
                                      bool independent)
{
    packetstostream_tstate_t *ts    = tunnelGetState(t);
    ipv4stream_input_t       *input = &ls->read_input;
    for (unsigned sent = 0; input->draining;)
    {
        sbuf_t    *packet_buffer = input->ready;
        const bool resumed       = packet_buffer != NULL;
        input->ready             = NULL;
        if (packet_buffer == NULL && ! packetstostreamTryReadIPv4Packet(&ls->read_stream, &packet_buffer))
        {
            ipv4streamInputAdvance(input, &ls->read_stream);
            continue;
        }

        if (ts->sensitive_mode && packetstostreamFrameMatchesFillByte(packet_buffer, kSensitivePongByte))
        {
            const uint64_t now_us     = getHRTimeUs();
            const uint64_t elapsed_ms = ls->awaiting_pong ? (now_us - ls->ping_sent_at_us) / 1000U : 0;

            LOGD("PacketsToStream: received sensitive-mode pong after %llums (limit=%u ms)",
                 (unsigned long long) elapsed_ms,
                 (unsigned int) ts->tolerance_ms);
            lineReuseBuffer(l, packet_buffer);

            if (ls->awaiting_pong && now_us >= ls->pong_deadline_us)
            {
                LOGW("PacketsToStream: resetting connection: sensitive-mode pong exceeded tolerance "
                     "(elapsed_ms=%llu, tolerance_ms=%u)",
                     (unsigned long long) elapsed_ms,
                     (unsigned) ts->tolerance_ms);
                packetstostreamCloseOutputLineAndScheduleRecreate(t, packet_line, ls);
                return;
            }

            ls->awaiting_pong    = false;
            ls->ping_sent_at_us  = 0;
            ls->pong_deadline_us = 0;
            continue;
        }

        if (! resumed && ! packetstostreamValidatePacket(ts->packet_validation_level, packet_buffer, "downstream"))
        {
            lineReuseBuffer(l, packet_buffer);
            continue;
        }

        // A send from this stream frame queues on another line. Keep the
        // suffix in compact form until both carriers can take independent work.
        if (sent == kIpv4StreamTurnPackets || (! independent && sent != 0) ||
            (independent && (! tunnelDispatchCanStartBatch(packet_line) || ! tunnelDispatchCanStartBatch(l))))
        {
            input->ready = packet_buffer;
            break;
        }
        ++sent;
        if (independent)
        {
            lineDeliverRoutedPayload(packet_line,
                                     tunnelPrevDownstreamPayload,
                                     t,
                                     packet_buffer,
                                     ipv4streamInputCopyRoute(input->active.packet_route));
        }
        else
            tunnelPrevDownstreamPayload(t, packet_line, packet_buffer);
    }

    if (! input->draining)
    {
        if (! input->paused)
            return;
        if (tunnelInputBlocked(t, l, false))
            tunnelUnblockDownstreamPayload(t, l);
        // A final packet can queue another read on this carrier.
        if (tunnelDispatchCanStartBatch(l) && tunnelDispatchCanStartBatch(packet_line))
        {
            input->paused = false;
            tunnelNextUpstreamResume(t, l);
            return;
        }
    }

    if (! ipv4streamInputDefer(input, &ls->read_stream, t, l, packetstostreamContinueInput))
    {
        packetstostreamCloseOutputLineAndScheduleRecreate(t, packet_line, ls);
        return;
    }
    // The carrier queue owns ordinary reads. A nonempty packet context
    // needs a separate snapshot per read in the bounded parser FIFO.
    if (input->draining && ! lineHasPacketRoute(packet_line) && ! tunnelInputBlocked(t, l, false))
        tunnelBlockDownstreamPayload(t, l);
    if (! input->paused)
    {
        input->paused = true;
        tunnelNextUpstreamPause(t, l);
    }
}

static void packetstostreamContinueInput(void *userdata)
{
    const ipv4stream_input_t *input       = userdata;
    tunnel_t                 *t           = input->owner;
    line_t                   *l           = input->carrier;
    line_t                   *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), lineGetWID(l));
    packetstostream_lstate_t *ls          = lineGetState(packet_line, t);
    if (! tunnelDispatchAdmitCallback(l, t) || ls->line != l)
        return;

    // The deferred callback owns this turn. A packet-side reversal waits
    // for its return, and every local close exits the parser immediately.
    packetstostreamDrainInput(t, l, packet_line, ls, true);
}

void packetstostreamTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    line_t                   *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), lineGetWID(l));
    packetstostream_lstate_t *ls          = lineGetState(packet_line, t);
    assert(ls->line == l && ls->read_stream.pool != NULL);

    const ipv4stream_input_result_t admission =
        ipv4streamInputAdmit(&ls->read_input, &ls->read_stream, buf, packet_line, NULL);
    if (admission == kIpv4StreamInputRejected)
    {
        const buffer_budget_cost_t usage           = bufferbudgetGetUsage(&ls->read_input.budget);
        const buffer_budget_cost_t limits          = bufferbudgetGetLimits(&ls->read_input.budget);
        const size_t               incoming_bytes  = sbufGetLength(buf);
        const size_t               incoming_charge = sbufGetQueueCharge(buf);
        LOGW("PacketsToStream: resetting carrier: nested input refused: %s "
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
        packetstostreamCloseOutputLineAndScheduleRecreate(t, packet_line, ls);
        return;
    }
    if (admission == kIpv4StreamInputDrain)
        packetstostreamDrainInput(t, l, packet_line, ls, false);
}
