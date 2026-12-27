#include "structure.h"

#include "loggers/network_logger.h"

bool ptcEnsureNextInit(tunnel_t *t, line_t *l, ptc_lstate_t *ls)
{
    ptc_tstate_t *state = tunnelGetState(t);
    if (state->source_epoch != NULL &&
        UNLIKELY(ls->source_epoch == 0 ||
                 state->source_epoch(state->source_epoch_context, &lineGetSourceAddressContext(l)->ip_address) !=
                     ls->source_epoch))
    {
        ptcCloseLineForStop(t, l);
        return false;
    }
    if (ls->next_init_sent)
    {
        return true;
    }

    ls->next_init_sent = true;
    return lineCallWithRef(l, tunnelNextUpstreamInit, t) && lineCanStartWork(l, t);
}

void ptcOpenLineTask(tunnel_t *t, line_t *l)
{
    if (! ptcNextGateEnter(t))
    {
        ptcCloseLineForStop(t, l);
        return;
    }

    ptc_lstate_t *ls = lineGetState(l, t);

    if (! ptcEnsureNextInit(t, l, ls))
    {
        ptcNextGateLeave(t);
        return;
    }

    if (ls->kind == kPtcLineKindUdp && ! ptcArmUdpIdleOnOwnerThread(ls))
    {
        tunnelCloseFrom(t, l);
    }
    ptcNextGateLeave(t);
}

static void ptcSettleFeedback(void *userdata)
{
    ptc_lstate_t  *ls                 = userdata;
    if (wwLwipBridgeContinueReceive(&ls->feedback_credit, ls->tunnel, ls->line, ls->read_paused, ptcDeliverPayloadTask))
        return;
    const uint32_t received           = ls->feedback_credit.pending;
    ls->feedback_credit.pending       = 0;
    // A Resume can be followed by another Pause in the same wake.
    // Combine its held subset with newly delivered bytes only after both settle.
    const bool update_window = ! ls->read_paused && ls->read_paused_len != 0;
    if (received != 0 || update_window)
    {
        ww_lwip_engine_t *previous;
        const bool        entered = wwLwipEngineEnter(ls->engine, &previous);
        assert(entered);
        discard entered;
        if (ptcPausedReadAccumulateLocked(ls, received) && ! ls->read_paused &&
            ptcReturnReceiveCreditLocked(ls, ls->read_paused_len))
        {
            ls->read_paused_len = 0;
            if (update_window && ls->tcp_pcb != NULL)
                tcp_output(ls->tcp_pcb);
        }
        wwLwipEngineLeave(ls->engine, previous);
    }
}

static void ptcResumeWriter(void *userdata)
{
    ptc_lstate_t *ls = userdata;
    if (! ls->write_paused && ls->write_pause_sent && ls->tcp_pcb != NULL && tunnelCanSend(ls->tunnel, ls->line, true))
    {
        tunnel_t *t = ls->tunnel;
        if (! ptcNextGateEnter(t))
        {
            ptcCloseLineForStop(t, ls->line);
            return;
        }
        ls->write_pause_sent = false;
        tunnelNextUpstreamResume(t, ls->line);
        ptcNextGateLeave(t);
    }
}

void ptcAwaitFeedback(ptc_lstate_t *ls)
{
    wwLwipBridgeAwaitFeedback(
        &ls->feedback_credit, ls->tunnel, ls->line, true, ls->read_paused_len, ptcSettleFeedback, ls);
}

static void ptcSubmitHeldDatagram(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    // Validate the source epoch against this packet's restored route.
    if (ptcEnsureNextInit(t, l, lineGetState(l, t)))
        tunnelNextUpstreamPayload(t, l, buf);
    else
        bufferpoolReuseBuffer(pool, buf);
}

static void ptcDeliverHeldDatagram(void *userdata)
{
    ptc_lstate_t *ls = userdata;
    tunnel_t     *t  = ls->tunnel;
    if (! ptcNextGateEnter(t))
    {
        ptcCloseLineForStop(t, ls->line);
        return;
    }
    udpIngressDeliver(&ls->udp_ingress, ls->line, t, ptcSubmitHeldDatagram, ptcDeliverHeldDatagram, ls);
    ptcNextGateLeave(t);
}

void ptcDeliverPayloadTask(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    buffer_pool_t *pool = lineGetBufferPool(l);

    if (! ptcNextGateEnter(t))
    {
        bufferpoolReuseBuffer(pool, buf);
        ptcCloseLineForStop(t, l);
        return;
    }

    ptc_lstate_t *ls = lineGetState(l, t);

    if (! ptcEnsureNextInit(t, l, ls))
    {
        bufferpoolReuseBuffer(pool, buf);
        ptcNextGateLeave(t);
        return;
    }

    if (ls->kind == kPtcLineKindUdp)
    {
        if (! ptcArmUdpIdleOnOwnerThread(ls))
        {
            bufferpoolReuseBuffer(pool, buf);
            tunnelCloseFrom(t, l);
            ptcNextGateLeave(t);
            return;
        }
        if (ls->read_paused)
            lineReuseBuffer(l, buf);
        else
            udpIngressReceive(
                &ls->udp_ingress, l, t, true, buf, NULL, 0, tunnelNextUpstreamPayload, ptcDeliverHeldDatagram, ls);
    }
    else
    {
        sbuf_t *piece =
            wwLwipBridgeReceive(&ls->feedback_credit, l, true, buf, ls->read_paused && ls->read_paused_len != 0);
        if (piece != NULL)
            tunnelNextUpstreamPayload(t, l, piece);
        if (lineCanStartWork(l, t))
            ptcAwaitFeedback(ls);
    }
    ptcNextGateLeave(t);
}

void ptcCloseLineTask(tunnel_t *t, line_t *l)
{
    ptc_lstate_t *ls = lineGetState(l, t);
    if (! ptcNextGateEnter(t))
    {
        ptcCloseLineForStop(t, l);
        return;
    }
    if (ptcEnsureNextInit(t, l, ls))
        wwLwipBridgePeerFinished(&ls->feedback_credit, t, l, false, ptcWriteRetryTask);
    ptcNextGateLeave(t);
}

void ptcResumeUpstreamTask(tunnel_t *t, line_t *l)
{
    ptc_lstate_t *ls = lineGetState(l, t);
    if (ls->write_paused || ls->tcp_pcb == NULL)
        return;
    if (tunnelInputBlocked(t, l, false))
        tunnelUnblockDownstreamPayload(t, l);
    if (lineCanStartWork(l, t) && ls->write_pause_sent && tunnelCanSend(t, l, true))
    {
        const bool waiting = tunnelDecide(
            t, l, false, kTunnelDecisionInputDrained, false, &ls->feedback_credit.writer, ptcResumeWriter, ls);
        discard    waiting;
    }
}
