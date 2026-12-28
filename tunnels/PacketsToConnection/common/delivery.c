#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"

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

static void ptcRead(tunnel_t *t, line_t *l, ptc_lstate_t *ls, sbuf_t *buf)
{
    const bool     retry    = buf == NULL;
    const uint32_t received = wwLwipBridgeReceive(&ls->receive_credit, t, l, true, buf);
    if (! received)
        return;

    ww_lwip_engine_t *previous;
    const bool        entered = wwLwipEngineEnter(ls->engine, &previous);
    assert(entered);
    discard entered;
    if (ptcReturnReceiveCreditLocked(ls, received) && retry && ls->tcp_pcb)
        tcp_output(ls->tcp_pcb);
    wwLwipEngineLeave(ls->engine, previous);
}

void ptcRetryRead(tunnel_t *t, line_t *l)
{
    if (! ptcNextGateEnter(t))
    {
        ptcCloseLineForStop(t, l);
        return;
    }
    ptc_lstate_t *ls = lineGetState(l, t);
    if (ptcEnsureNextInit(t, l, ls))
        ptcRead(t, l, ls, NULL);
    ptcNextGateLeave(t);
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

void ptcProtocolProgress(tunnel_t *t, line_t *l)
{
    ptc_lstate_t *ls = lineGetState(l, t);
    if (! tunnelNotified(t, l, true, kNotifyDelivery) || ! ls->udp_ingress)
        return;
    if (! ptcNextGateEnter(t))
    {
        ptcCloseLineForStop(t, ls->line);
        return;
    }
    udpIngressDeliver(&ls->udp_ingress, ls->line, t, ptcSubmitHeldDatagram);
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
        udpIngressReceive(&ls->udp_ingress, l, t, true, buf, NULL, 0, tunnelNextUpstreamPayload);
    }
    else
    {
        ptcRead(t, l, ls, buf);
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
        wwLwipBridgePeerFinished(&ls->receive_credit, t, l, true, ptcWriteRetryTask);
    ptcNextGateLeave(t);
}

void ptcResumeUpstreamTask(tunnel_t *t, line_t *l)
{
    ptc_lstate_t *ls = lineGetState(l, t);
    if (ls->write_paused || ls->tcp_pcb == NULL)
        return;
    if (! ptcNextGateEnter(t))
    {
        ptcCloseLineForStop(t, l);
        return;
    }
    tunnelReleaseDownstreamInput(t, l);
    ptcNextGateLeave(t);
}
