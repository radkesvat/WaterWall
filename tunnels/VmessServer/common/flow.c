#include "internal.h"
#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"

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
    if (tunnelFeedbackPending(&ls->response_wake))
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

static void continueResponse(void *userdata)
{
    vmessserver_lstate_t *ls   = userdata;
    tunnel_t             *t    = ls->tunnel;
    line_t               *line = ls->line;
    if (vmessserverDrainResponse(t, line, false) && ls->request.command == kVmessCmdUdp && ! ls->packetaddr &&
        ! ls->response_paused)
        vmessserverNotifyUdpPermission(t, line);
}

static void waitForWriter(vmessserver_lstate_t *ls)
{
    const bool tcp = ls->request.command == kVmessCmdTcp;
    if (! tunnelDecide(
            ls->tunnel, ls->line, false, kTunnelDecisionWritable, tcp, &ls->response_wake, continueResponse, ls))
    {
        vmessserverReason(ls, kVmessServerReasonAdmission);
        tunnelFailLine(ls->tunnel, ls->line);
    }
}

void vmessserverSchedulePacketReplies(vmessserver_lstate_t *client)
{
    if (! client->response_paused && ! tunnelFeedbackPending(&client->response_wake) &&
        (bufferqueueGetEntryCount(&client->pending_down) || client->reply_resume_due))
        waitForWriter(client);
}

bool vmessserverDrainResponse(tunnel_t *t, line_t *line, bool admitted)
{
    vmessserver_lstate_t *ls = lineGetState(line, t);
    if (ls->closing_output || tunnelFeedbackPending(&ls->response_wake))
        return false;
    const bool tcp  = ls->request.command == kVmessCmdTcp;
    unsigned   sent = 0;
    while ((bufferqueueGetEntryCount(&ls->pending_down) || ls->reply_resume_due) &&
           (tcp || admitted || ! ls->response_paused))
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
        if (! admitted && (tunnelNeighborPayloadBlocked(t, line, false) || tunnelPressurePending(t, line, false) ||
                           (ls->packetaddr && sent == kVmessServerBurst)))
        {
            waitForWriter(ls);
            return false;
        }
        /* Even the last handoff can reblock the wire or send Pause. */
        if (ls->reply_resume_due && bufferbudgetAtLowWater(bufferbudgetGetUsage(&ls->response_budget),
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
                tunnelInputHoldClose(&ls->input_hold, t, line, true);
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
            ls->reply_resume_due  = true;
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
