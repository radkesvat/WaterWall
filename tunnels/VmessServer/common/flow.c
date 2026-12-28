#include "../../Internals/paired_pressure.h"
#include "internal.h"
#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

static bool vmessserverDrainResponse(tunnel_t *t, line_t *line, bool admitted);

static sbuf_t *encodeFrame(line_t *line, vmessserver_lstate_t *ls, const uint8_t *data, size_t size, bool eof,
                           wcrypto_status_t *status)
{
    buffer_pool_t *pool     = lineGetBufferPool(line);
    size_t         prefix   = ls->response_sent ? 0 : VMESS_RESPONSE_HEADER_SIZE;
    const size_t   overhead = vmessBodyMaxOverhead(ls->output_crypto.security, ls->output_crypto.options);
    const size_t   capacity = prefix + size + overhead;
    sbuf_t        *frame    = bufferpoolGetBestFit(pool, capacity, bufferpoolGetLargeBufferPadding(pool));
    size_t         written  = 0;
    *status                 = vmessBodySeal(
        &ls->output_crypto, data, size, eof, sbufGetMutablePtr(frame) + prefix, capacity - prefix, &written);
    if (*status != kWCryptoOk)
    {
        lineReuseBuffer(line, frame);
        return NULL;
    }
    if (prefix)
        memoryCopy(sbufGetMutablePtr(frame), ls->response_header, prefix);
    sbufSetLength(frame, (prefix + written));
    ls->response_sent        = true;
    vmessserver_tstate_t *ts = tunnelGetState(ls->tunnel);
    if (! ls->output_crypto.raw)
        atomicAddU64(&ts->stats.tx_records, 1);
    atomicAddU64(&ts->stats.tx_wire_bytes, prefix + written);
    if (ls->output_crypto.security != VMESS_SECURITY_NONE && ls->output_crypto.counter == 0)
        atomicAddU64(&ts->stats.wrap_events, 1);
    return frame;
}

static void sendTermination(tunnel_t *t, line_t *line)
{
    vmessserver_lstate_t *ls = lineGetState(line, t);
    vmessserver_tstate_t *ts = tunnelGetState(t);
    if (! ts->send_termination || ! ls->crypto_ready || ls->closing_output || ls->output_crypto.ended ||
        ls->phase == kVmessServerPhaseClosing)
        return;
    ls->closing_output = true;
    wcrypto_status_t status;
    sbuf_t          *frame = encodeFrame(line, ls, NULL, 0, true, &status);
    if (! frame)
        return;
    if (! sbufGetLength(frame))
    {
        lineReuseBuffer(line, frame);
        return;
    }
    tunnelPrevDownstreamPayload(t, line, frame);
}

/* Every caller has a carrier frame, a backend's association reference
 * or an owner wake. The wire owns the remaining plaintext and the next
 * record ordinal even after the service detaches. */
void vmessserverFinishResponse(tunnel_t *t, line_t *line)
{
    vmessserver_lstate_t *ls = lineGetState(line, t);
    assert(ls->line_kind == kVmessServerLineKindClient && ls->tcp_service_line == NULL && ls->next_finished);
    if (tunnelNotifyPending(t, line, false, kNotifyGateOpen))
        return;
    if (bufferqueueGetEntryCount(&ls->pending_down))
    {
        discard vmessserverDrainResponse(t, line, false);
        return;
    }
    if (! tunnelCanSend(t, line, false))
    {
        tunnelFailLine(t, line);
        return;
    }
    sendTermination(t, line);
    tunnelCompleteFinish(t, line);
}

static bool vmessserverCheckUdpWriter(tunnel_t *t, line_t *line, bool yield)
{
    const tunnel_progress_t progress = yield ? tunnelYieldWriter(t, line, false) : tunnelWriteDownstream(t, line);
    if (progress == kTunnelFlowStopped && lineCanStartWork(line, t) && ! tunnelOutputSealed(t, line, false))
    {
        vmessserverReason(lineGetState(line, t), kVmessServerReasonAdmission);
        tunnelFailLine(t, line);
    }
    return progress == kTunnelFlowProceed;
}

/* Native UDP returns permission only after earlier wire writes settle.
 * Refresh the sampled hold on writer retries too. */
void vmessserverWatchUdpPermission(vmessserver_lstate_t *client)
{
    tunnel_t             *t       = client->tunnel;
    line_t               *backend = client->udp_remote_line;
    assert(! client->packetaddr);
    if (! backend || ! tunnelDispatchAdmitCallback(backend, t) || ! tunnelCanSend(t, backend, true) ||
        ! tunnelCanSend(t, client->line, false))
        return;
    if (pairedConsumerPaused(t, client->line, false))
        tunnelHoldPressure(t, backend, false);
    else if (vmessserverCheckUdpWriter(t, client->line, false))
        tunnelReleaseDownstreamInput(t, backend);
}

/* Both a UDP suffix and the final permission change depend on this same
 * wire output. Recheck the live backend only after draining the suffix. */
void vmessserverUdpWritable(tunnel_t *t, line_t *line)
{
    vmessserver_lstate_t *ls = lineGetState(line, t);
    if (vmessserverDrainResponse(t, line, false) && ! ls->packetaddr)
        vmessserverWatchUdpPermission(ls);
}

void vmessserverSchedulePacketReplies(vmessserver_lstate_t *client)
{
    // Enter on the wire's own turn even when a backend can enqueue inline.
    discard vmessserverCheckUdpWriter(client->tunnel, client->line, true);
}

static bool vmessserverDrainResponse(tunnel_t *t, line_t *line, bool admitted)
{
    vmessserver_lstate_t *ls = lineGetState(line, t);
    if (ls->closing_output || tunnelNotifyPending(t, line, false, kNotifyGateOpen))
        return false;
    const bool tcp  = ls->request.command == kVmessCmdTcp;
    unsigned   sent = 0;
    while (bufferqueueGetEntryCount(&ls->pending_down) || ls->replies_throttled)
    {
        /* Start a fresh delivery immediately. A private suffix must wait
         * for earlier writes and their feedback, also after service loss. */
        if (! tunnelCanSend(t, line, false))
        {
            /* The wire reader can leave before this turn or during an
             * earlier record. A live service still needs its uploads. */
            if ((! ls->tcp_service_line && ! ls->packetaddr) || ! tunnelOutputSealed(t, line, false))
                tunnelFailLine(t, line);
            return false;
        }
        if (! admitted && tcp && tunnelNeighborPayloadBlocked(t, line, false))
        {
            if (! tunnelNotifyGateOpen(t, line, false, true))
            {
                vmessserverReason(ls, kVmessServerReasonAdmission);
                tunnelFailLine(t, line);
            }
            return false;
        }
        if (! admitted && ! tcp && ! vmessserverCheckUdpWriter(t, line, ls->packetaddr && sent == kVmessServerBurst))
            return false;
        /* Even the last handoff can block the wire or apply a hold. */
        if (ls->replies_throttled && bufferbudgetAtLowWater(bufferbudgetGetUsage(&ls->response_budget),
                                                            bufferbudgetGetLimits(&ls->response_budget)))
        {
            vmessserverReleasePacketWriters(ls);
            if (! bufferqueueGetEntryCount(&ls->pending_down))
                break;
        }
        admitted               = false;
        sbuf_t      *out       = bufferqueuePopFrontReserved(&ls->pending_down, &ls->response_reservation);
        const size_t available = sbufGetLength(out);
        if (! available)
        {
            bufferbudgetReservationRelease(&ls->response_reservation);
            lineReuseBuffer(line, out);
            continue;
        }
        assert(tcp || available <= vmessBodyMaxPlaintext(ls->output_crypto.security, ls->output_crypto.options));
        const size_t     take = tcp ? min(available, (size_t) VMESS_TCP_RECORD_SIZE) : available;
        wcrypto_status_t status;
        sbuf_t          *frame = encodeFrame(line, ls, sbufGetRawPtr(out), take, false, &status);
        if (! frame)
        {
            bufferbudgetReservationRelease(&ls->response_reservation);
            lineReuseBuffer(line, out);
            if (status == kVmessCounterExhausted)
            {
                vmessserverReason(ls, kVmessServerReasonStrictExhaustion);
                atomicAddU64(&((vmessserver_tstate_t *) tunnelGetState(t))->stats.strict_exhaustion, 1);
                sendTermination(t, line);
            }
            if (ls->next_finished)
                tunnelCompleteFinish(t, line);
            else
                tunnelCloseFrom(t, line);
            return false;
        }
        /* Publish the remainder before a callback can append or retire
         * the service. Moving its reservation never charges the body twice. */
        if (take < available)
        {
            sbufShiftRight(out, take);
            bufferbudgetReservationSetBytes(&ls->response_reservation, available - take);
            if (! bufferqueueTryPushFrontReserved(&ls->pending_down, &out, &ls->response_reservation))
            {
                LOGF("VmessServer: failed to restore a reserved response suffix");
                abortProgramNow(1);
            }
        }
        else
        {
            bufferbudgetReservationRelease(&ls->response_reservation);
            lineReuseBuffer(line, out);
        }
        ++sent;
        tunnelPrevDownstreamPayload(t, line, frame);
    }
    if (ls->next_finished)
    {
        vmessserverFinishResponse(t, line);
        return false;
    }
    return true;
}

void vmessserverForwardResponse(vmessserver_lstate_t *backend, sbuf_t *buf, size_t application_bytes)
{
    tunnel_t             *t    = backend->tunnel;
    line_t               *line = backend->client_line;
    vmessserver_lstate_t *ls   = lineGetState(line, t);
    if (ls->closing_output || ! ls->crypto_ready)
    {
        lineReuseBuffer(line, buf);
        return;
    }
    if (ls->request.command == kVmessCmdUdp &&
        (sbufGetLength(buf) == 0 ||
         sbufGetLength(buf) > vmessBodyMaxPlaintext(ls->output_crypto.security, ls->output_crypto.options)))
    {
        if (sbufGetLength(buf) != 0)
            vmessserverDrop(ls, kVmessServerReasonUdpOversize);
        lineReuseBuffer(line, buf);
        return;
    }
    const bool older = bufferqueueGetEntryCount(&ls->pending_down) != 0;
    if (! bufferqueueTryPushBack(&ls->pending_down, &buf))
    {
        lineReuseBuffer(line, buf);
        vmessserverReason(ls, kVmessServerReasonAdmission);
        tunnelFailLine(t, line);
        return;
    }
    atomicAddU64(&((vmessserver_tstate_t *) tunnelGetState(t))->stats.tx_application_bytes, application_bytes);
    if (ls->packetaddr)
    {
        if (bufferbudgetAtHighWater(bufferbudgetGetUsage(&ls->response_budget),
                                    bufferbudgetGetLimits(&ls->response_budget)))
        {
            ls->replies_throttled = true;
            vmessserverHoldPacketWriter(backend);
        }
        vmessserverSchedulePacketReplies(ls);
        return;
    }
    discard vmessserverDrainResponse(t, line, ! older && lineQueuedPayloadCount(line, false) < kVmessServerBurst);
}

void vmessserverOnSelectedEstablished(tunnel_t *t, line_t *l, vmessserver_lstate_t *ls)
{
    const bool tcp = ls->line_kind == kVmessServerLineKindTcpService;
    assert(tcp || ls->line_kind == kVmessServerLineKindUdpRemote);
    line_t *client = ls->client_line;
    if (! client || ! tunnelDispatchAdmitCallback(client, t))
        return;
    vmessserver_lstate_t *client_ls = lineGetState(client, t);
    if (client_ls->phase == kVmessServerPhaseClosing ||
        (tcp ? client_ls->tcp_service_line != l : ! vmessserverUdpMember(t, client_ls, l)))
        return;
    ls->phase        = tcp ? kVmessServerPhaseTcpEstablished : kVmessServerPhaseUdpEstablished;
    client_ls->phase = ls->phase;
    if (tcp || ! client_ls->transport_est_sent)
    {
        client_ls->transport_est_sent = true;
        tunnelPrevDownstreamEst(t, client);
    }
}

static void backendProgress(tunnel_t *t, line_t *line, vmessserver_lstate_t *backend)
{
    line_t *wire = backend->client_line;
    if (! wire)
        return;
    if (tunnelNotified(t, line, true, kNotifyPressure))
    {
        if (backend->line_kind == kVmessServerLineKindTcpService)
            pairedPressureSync(t, line, wire, true);
        else
            vmessserverBackendChanged(backend);
    }
    if (! tunnelNotified(t, line, true, kNotifyCapacity | kNotifyDelivery))
        return;
    vmessserver_lstate_t *client = lineGetState(wire, t);
    if (client->waiting_for_remote != line)
        return;
    client->waiting_for_remote = NULL;
    const bool closing         = tunnelFinishIsDeferred(t, wire);
    if (closing ? ! tunnelDispatchHasTime(wire) : ! tunnelDispatchAdmitCallback(wire, t))
        return;
    // A final TCP drain and UDP reassignment wait for runnable reactions.
    const bool armed = tunnelNotified(t, line, true, kNotifyDelivery) ? tunnelNotifyIdle(t, wire, true, closing)
                                                                      : tunnelRequestTurn(t, wire, true, closing);
    if (! armed)
        tunnelFailLine(t, wire);
}

void vmessserverProgress(tunnel_t *t, line_t *line)
{
    vmessserver_lstate_t *ls = lineGetState(line, t);
    if (ls->line_kind != kVmessServerLineKindClient)
    {
        backendProgress(t, line, ls);
        return;
    }
    if (tunnelNotified(t, line, false, kNotifyPressure))
    {
        if (ls->tcp_service_line)
            pairedPressureSync(t, line, ls->tcp_service_line, false);
        else if (ls->udp_remote_line)
            vmessserverWatchUdpPermission(ls);
    }
    // A departing service hands any remaining response to the wire.
    if (ls->next_finished)
    {
        vmessserverFinishResponse(t, line);
        return;
    }
    // Both directions can be ready. A reblocked writer still owes the
    // upload a turn, but a terminal write can retire this slot inline.
    if (tunnelNotified(t, line, false, kNotifyGateOpen))
    {
        discard vmessserverDrainResponse(t, line, false);
        if (! lineCanStartWork(line, t))
            return;
    }
    const bool retired = tunnelNotified(t, line, false, kNotifyTurn);
    if (retired)
        vmessserverUpdateUdpSourcePause(t, line);
    if (tunnelNotified(t, line, true, kNotifyTurn | kNotifyIdle))
        vmessserverResumeInput(ls);
    else if (retired && (tunnelInputHasItem(t, line, true) || ls->input_crypto.pending))
        vmessserverResumeInput(ls);
}
