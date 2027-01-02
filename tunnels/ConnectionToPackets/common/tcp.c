#include "structure.h"

#include "loggers/network_logger.h"

/*
 * Clears every callback lwIP could still use to reach this line state. Once this
 * has run under the owner engine, no in-flight or future lwIP callback can observe
 * `ls`, which is what makes destroying the line state afterwards safe.
 */
struct tcp_pcb *ctpTcpDetachCallbacksLocked(ctp_lstate_t *ls)
{
    struct tcp_pcb *pcb = ls->tcp_pcb;

    if (pcb == NULL)
    {
        return NULL;
    }

    tcp_arg(pcb, NULL);
    tcp_recv(pcb, NULL);
    tcp_sent(pcb, NULL);
    tcp_poll(pcb, NULL, 0);
    tcp_err(pcb, NULL);
    pcb->connected = NULL;

    /*
     * Both wakeup states go with the callbacks that produced them. The poll is
     * disarmed by the tcp_poll() above; clearing the flag keeps a later flush
     * from believing one is still installed. A queued retry task may still be in
     * flight, but it will find no pcb and do nothing, so the slot it was holding
     * is free.
     */
    ls->write_poll_armed   = false;
    ls->write_retry_queued = false;
    ls->tcp_pcb            = NULL;
    return pcb;
}

/*
 * The one TX-only shutdown of a connected flow, and nothing else.
 *
 * It never frees the pcb: every state it accepts moves to FIN_WAIT_1 or
 * LAST_ACK, and the caller still owns the pointer afterwards. That is the whole
 * reason it is separate from the close paths. The helper it replaced answered a
 * refusal with tcp_close(), which both sets TF_RXCLOSED - so lwIP resets the
 * connection on the peer's next legal byte, exactly what a half-close exists to
 * allow - and may free the pcb, so callers could not tell from an err_t whether
 * they still had one.
 *
 * It also cannot be called twice. lwIP changes the state on success and answers
 * ERR_CONN the second time; the closer treats sending the FIN as a one-way
 * transition for the same reason.
 */
err_t ctpTcpSendFinLocked(struct tcp_pcb *pcb)
{
    if (pcb->state != ESTABLISHED && pcb->state != CLOSE_WAIT && pcb->state != SYN_RCVD)
    {
        // Reported rather than worked around: the caller resets instead.
        return ERR_CONN;
    }

    return tcp_shutdown(pcb, 0, 1);
}

void ctpTcpReturnReceiveCreditLocked(ctp_lstate_t *ls, uint32_t amount)
{
    assert(ls->tcp_pcb != NULL);
    assert(amount <= ls->rx_uncredited);

    if (amount > 0)
        tcp_recved32(ls->tcp_pcb, amount);
    ls->rx_uncredited -= amount;
}

/*
 * A terminal active-flow transition. The registry is cleared before tcp_abort()
 * can free the pcb, and both operations happen inside the caller's one owner-engine
 * section, so Stop can never observe a freed pcb through the registry.
 */
bool ctpTcpAbortFlowLocked(tunnel_t *t, ctp_lstate_t *ls)
{
    struct tcp_pcb *pcb = ctpTcpDetachCallbacksLocked(ls);

    ctpFlowUnregister(t, ls);
    if (pcb == NULL)
    {
        return false;
    }

    tcp_abort(pcb);
    return true;
}

bool ctpTcpOpenFlow(tunnel_t *t, line_t *l, ctp_lstate_t *ls, const ip_addr_t *dest_ip, uint16_t dest_port)
{
    ctp_tstate_t   *ts  = tunnelGetState(t);
    struct tcp_pcb *pcb = NULL;
    bool            ok  = false;

    assert(currentThreadOwnsWorker(lineGetWID(l)));
    ls->engine = wwLwipRuntimeGet(lineGetWID(l));
    if (ls->engine == NULL)
        return false;
    ww_lwip_engine_t *previous;
    const bool        entered = wwLwipEngineEnter(ls->engine, &previous);
    assert(entered);
    discard entered;

    /* Main quiescence can close admission during this owner's stack work. */
    if (UNLIKELY(! ctpTunnelAccepting(t)))
    {
        goto done;
    }

    ctp_netif_ctx_t *ctx = ctpEnsureNetifLocked(t, lineGetWID(l));
    if (ctx == NULL)
    {
        LOGE("ConnectionToPackets: could not create the virtual netif for worker %d", workerWIDForLog(lineGetWID(l)));
        goto done;
    }

    if (! ctpHandoffPrepareTcp(
            ts->handoff_budget, ctx->netif.mtu, bufferpoolGetLargeBufferPadding(lineGetBufferPool(l))))
    {
        LOGE("ConnectionToPackets: refusing TCP flow: insufficient capacity for packet output");
        goto done;
    }

    pcb = tcp_new_ip_type(IPADDR_TYPE_V4);
    if (pcb == NULL)
    {
        LOGE("ConnectionToPackets: out of lwIP TCP pcbs, closing this flow");
        goto done;
    }

    const err_t cc_error = tcp_set_congestion_control(pcb, ts->tcp_congestion_control);
    if (cc_error != ERR_OK)
    {
        LOGE("ConnectionToPackets: could not select TCP congestion control (lwip_error=%d)", (int) cc_error);
        goto done;
    }

    ip_addr_t local_ip;
    ipAddrCopyFromIp4(local_ip, ts->source_ip);

    const err_t netif_error = tcp_bind_netif_checked(pcb, &ctx->netif);
    if (netif_error != ERR_OK)
    {
        LOGE("ConnectionToPackets: refusing TCP flow: netif binding failed (lwip_error=%d)", (int) netif_error);
        goto done;
    }

    // Reserve the complete wire tuple before publishing its return route or
    // sending a SYN. Other destinations can share the same source port.
    const err_t bind_error = wwLwipTcpBindConnected(pcb, &local_ip, dest_ip, dest_port);
    if (bind_error != ERR_OK)
    {
        LOGE("ConnectionToPackets: refusing TCP flow: virtual source-port binding failed "
             "(lwip_error=%d, destination_port=%u)",
             (int) bind_error,
             (unsigned) dest_port);
        goto done;
    }

    ls->netif_ctx = ctx;
    ls->tcp_pcb   = pcb;
    ls->flow_key  = (ctp_flow_key_t) {
         .remote_addr_network = ip_2_ip4(dest_ip)->addr,
         .local_addr_network  = ip4_addr_get_u32(&ts->source_ip),
         .remote_port         = dest_port,
         .local_port          = pcb->local_port,
         .protocol            = IP_PROTO_TCP,
    };

    if (! ctpFlowRegister(t, ls, pcb, IP_PROTO_TCP))
    {
        ls->tcp_pcb = NULL;
        goto done;
    }

    tcp_arg(pcb, ls);
    tcp_recv(pcb, ctpTcpRecvCallback);
    tcp_sent(pcb, ctpTcpSentCallback);
    tcp_err(pcb, ctpTcpErrorCallback);
    tcp_nagle_disable(pcb);

    const err_t connect_error = tcp_connect(pcb, dest_ip, dest_port, ctpTcpConnectedCallback);
    if (connect_error != ERR_OK)
    {
        LOGE("ConnectionToPackets: refusing TCP flow: active open failed (lwip_error=%d, destination_port=%u)",
             (int) connect_error,
             (unsigned) dest_port);
        ctpFlowUnregister(t, ls);
        discard ctpTcpDetachCallbacksLocked(ls);
        goto done;
    }

    pcb = NULL; // ownership stays with the flow
    ok  = true;

done:
    if (pcb != NULL)
    {
        if (tcp_close(pcb) != ERR_OK)
        {
            tcp_abort(pcb);
        }
    }
    wwLwipEngineLeave(ls->engine, previous);
    return ok;
}

/* Keep pre-connect input and each unsent suffix in WW. Only a protected
 * writer or Finish can borrow this cursor inside the owner engine. */
ctp_flush_result_t ctpFlushPendingLocked(ctp_lstate_t *ls)
{
    struct tcp_pcb    *pcb    = ctpTunnelAccepting(ls->tunnel) ? ls->tcp_pcb : NULL;
    ctp_flush_result_t result = kCtpFlushProgressed;
    stream_input_t    *stream = inputStream(tunnelInput(ls->tunnel, ls->line, true));
    assert(stream);
    streamDiscardEmpty(stream);
    if (pcb != NULL && ls->connected)
    {
        const err_t written = wwLwipBridgeWriteInput(pcb, stream);
        if (written != ERR_OK && written != ERR_MEM)
            return kCtpFlushTerminal;
        if (written == ERR_MEM)
            result = kCtpFlushRetryable;
    }
    ls->write_blocked = streamAvailable(stream) != 0;

    // The connection task owns pre-connect progress. Once connected, a
    // first refused write has no outstanding ACK. Poll must retry it.
    if (ls->write_blocked && ls->connected && pcb != NULL)
    {
        tcp_poll(pcb, ctpTcpPollCallback, kCtpWritePollInterval);
        ls->write_poll_armed = true;
    }
    else if (ls->write_poll_armed && pcb != NULL)
    {
        tcp_poll(pcb, NULL, 0);
        ls->write_poll_armed = false;
    }

    return result;
}

/* Poll and sent callbacks execute in this engine. One owner-local latch
 * bounds scheduled write retries. Required refusal detaches the producer and
 * records the terminal line for owner reconciliation. */
static bool ctpQueueWriteRetryLocked(ctp_lstate_t *ls)
{
    if (ls->receive_credit.retry_write != NULL)
    {
        wwLwipBridgeWakeWriter(&ls->receive_credit, ls->tunnel, ls->line);
        return false;
    }
    if (ls->write_retry_queued || ! tunnelDispatchAdmitCallback(ls->line, ls->tunnel))
    {
        return false;
    }

    ls->write_retry_queued = true;

    const line_task_submit_result_e result = lineScheduleTask(ls->line, ctpResumeWriteTask, ls->tunnel, NULL);
    if (result == kLineTaskSubmitRejectedSettled)
    {
        ls->write_retry_queued = false;
        return ctpRequiredControlRefusedLocked(ls->tunnel, ls, "TCP write retry");
    }
    assert(result == kLineTaskSubmitAcceptedAsync);
    return false;
}

/* Preserve the scheduled callback boundary even though poll runs on the
 * owner loop. Replaying a queued write here would reenter lwIP. */
err_t ctpTcpPollCallback(void *arg, struct tcp_pcb *tpcb)
{
    ctp_lstate_t *ls = arg;

    if (ls == NULL || ls->kind != kCtpLineKindTcp || ls->tcp_pcb != tpcb)
    {
        return ERR_OK;
    }

    if (! ls->connected || ! ls->write_blocked)
    {
        tcp_poll(tpcb, NULL, 0);
        ls->write_poll_armed = false;
        return ERR_OK;
    }

    return ctpQueueWriteRetryLocked(ls) ? ERR_ABRT : ERR_OK;
}

err_t ctpTcpConnectedCallback(void *arg, struct tcp_pcb *tpcb, err_t err)
{
    ctp_lstate_t *ls = arg;

    if (ls == NULL || ls->kind != kCtpLineKindTcp || ls->tcp_pcb != tpcb)
    {
        return ERR_OK;
    }

    if (UNLIKELY(err != ERR_OK))
    {
        // lwIP only reports a failed connect through tcp_err(), so this is a
        // defensive branch rather than the normal refusal path.
        LOGD("ConnectionToPackets: tcp connect reported error %d", (int) err);

        // Released here rather than on the owner worker, so the close path finds
        // no pcb and cannot hand anything still queued to a drain: this
        // connection never came up and never will.
        discard ctpTcpAbortFlowLocked(ls->tunnel, ls);

        tunnelFailLine(ls->tunnel, ls->line);
        return ERR_ABRT;
    }

    assert(lineIsOnCurrentWorker(ls->line));

    if (tunnelDispatchAdmitCallback(ls->line, ls->tunnel))
    {
        /* Win the deadline race in this callback, before any queued task runs. */
        ls->connected = true;
        tunnelWakeCancel(&ls->connect_timer);
        const line_task_submit_result_e result = lineScheduleTask(ls->line, ctpEstablishedTask, ls->tunnel, NULL);
        if (result == kLineTaskSubmitRejectedSettled)
        {
            if (ctpRequiredControlRefusedLocked(ls->tunnel, ls, "TCP Established"))
            {
                return ERR_ABRT;
            }
        }
        else
        {
            assert(result == kLineTaskSubmitAcceptedAsync);
        }
    }

    return ERR_OK;
}

err_t ctpTcpRecvCallback(void *arg, struct tcp_pcb *tpcb, struct pbuf *p, err_t err)
{
    ctp_lstate_t *ls = arg;

    if (ls == NULL || ls->kind != kCtpLineKindTcp || ls->tcp_pcb != tpcb)
    {
        if (p != NULL)
        {
            pbuf_free(p);
        }
        return ERR_OK;
    }

    tunnel_t *t = ls->tunnel;
    line_t   *l = ls->line;

    assert(currentThreadOwnsWorker(lineGetWID(ls->line)));
    assert(wwLwipEngineCurrent() == ls->engine);

    if (err != ERR_OK)
    {
        // A terminal receive error overrides any pending orderly close.
        if (p != NULL)
        {
            pbuf_free(p);
        }

        const bool aborted = ctpDetachFlowLocked(t, ls, false);

        tunnelFailLine(ls->tunnel, ls->line);
        return aborted ? ERR_ABRT : ERR_OK;
    }

    if (p == NULL)
    {
        // A clean FIN ends reads. Keep this PCB until the owner has
        // submitted earlier receives and settled writes still parked in WW.
        if (tunnelDispatchAdmitCallback(l, t) &&
            lineScheduleTask(l, ctpCloseLineTask, t, NULL) == kLineTaskSubmitRejectedSettled &&
            ctpRequiredControlRefusedLocked(t, ls, "TCP peer-FIN close"))
            return ERR_ABRT;
        return ERR_OK;
    }

    // A late receive must leave the entire pbuf with lwIP for retry or reset.
    if (! tunnelDispatchAdmitCallback(l, t))
        return ERR_MEM;

    const uint32_t received = p->tot_len;
    buffer_pool_t *pool     = lineGetBufferPool(l);
    sbuf_t        *buf      = bufferpoolGetBestFit(pool, received, bufferpoolGetLargeBufferPadding(pool));

    sbufSetLength(buf, received);
    pbuf_copy_partial(p, sbufGetMutablePtr(buf), received, 0);

    if (UNLIKELY(received > UINT32_MAX - ls->rx_uncredited))
    {
        lineReuseBuffer(l, buf);
        pbuf_free(p);
        const bool aborted = ctpTcpAbortFlowLocked(t, ls);
        tunnelFailLine(ls->tunnel, ls->line);
        return aborted ? ERR_ABRT : ERR_OK;
    }
    /*
     * Delivery has to leave the owner engine first, so it is handed to the owner
     * worker as a line task instead of calling prev from inside lwIP.
     */
    const line_task_submit_result_e delivery_result = lineScheduleTaskWithBuf(l, ctpDeliverPayloadTask, t, buf, NULL);
    if (delivery_result == kLineTaskSubmitRejectedSettled)
    {
        /* Scheduler cleanup owns the copied sbuf; lwIP retains and replays p. */
        return ERR_MEM;
    }
    assert(delivery_result == kLineTaskSubmitAcceptedAsync);

    ls->rx_uncredited += received;
    pbuf_free(p);
    return ERR_OK;
}

err_t ctpTcpSentCallback(void *arg, struct tcp_pcb *tpcb, u16_t len)
{
    discard len;

    ctp_lstate_t *ls = arg;

    if (ls == NULL || ls->kind != kCtpLineKindTcp || ls->tcp_pcb != tpcb)
    {
        return ERR_OK;
    }

    if (! ls->write_blocked)
    {
        return ERR_OK;
    }

    /*
     * tcp_sent only fires from ACK processing in tcp_input(), which for this pcb
     * always runs inside the injection worker's owner engine. The same owner
     * dispatches protocol timers and refused-data retries.
     */
    assert(currentThreadOwnsWorker(lineGetWID(ls->line)));
    assert(wwLwipEngineCurrent() == ls->engine);

    // The packet line can deliver an ACK after this connection's deadline or Abort.
    if (! tunnelDispatchHasTime(ls->line))
        return ERR_OK;

    // Acknowledge in the engine, then leave it before borrowing WW input.
    return ctpQueueWriteRetryLocked(ls) ? ERR_ABRT : ERR_OK;
}

void ctpTcpErrorCallback(void *arg, err_t err)
{
    ctp_lstate_t *ls = arg;

    if (ls == NULL)
    {
        return;
    }

    LOGD("ConnectionToPackets: tcp connection error %d", (int) err);

    // lwIP already freed the pcb before invoking this callback.
    ls->tcp_pcb = NULL;
    ctpFlowUnregister(ls->tunnel, ls);

    tunnelFailLine(ls->tunnel, ls->line);
}
