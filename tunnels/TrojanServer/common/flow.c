#include "internal.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

bool trojanserverIsUdp(const trojanserver_lstate_t *ls)
{
    return ls->line_kind == kTrojanServerLineKindClient &&
           (ls->phase == kTrojanServerPhaseUdpWaitPacket || ls->phase == kTrojanServerPhaseUdpEstablished);
}

bool trojanserverScheduleInput(trojanserver_lstate_t *client)
{
    if (tunnelRequestTurn(client->tunnel, client->line, true, false))
        return true;
    tunnelFailLine(client->tunnel, client->line);
    return false;
}

static bool drainDatagrams(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls)
{
    const size_t initial   = bufferreaderLength(&ls->reader);
    unsigned remaining = kTrojanUdpBurst;
    while (bufferreaderLength(&ls->reader) != 0)
    {
        bool at_capacity = ls->pending_udp == kTrojanUdpBurst;
        if (at_capacity || initial - bufferreaderLength(&ls->reader) >= kTunnelPayloadHandoffBytes || ! remaining)
        {
            if (! bufferreaderSettle(&ls->reader, kTrojanServerMaxInputCharge))
            {
                tunnelCloseFrom(t, l);
                return false;
            }
            ls->waiting_for_creator = at_capacity;
            return at_capacity || trojanserverScheduleInput(ls);
        }
        bool consumed;
        if (! trojanserverDecodeUdp(t, l, ls, &consumed))
            return false;
        if (! consumed)
            break;
        --remaining; // A frame for a retiring key still counts against this turn.
    }
    return true;
}

bool trojanserverPump(tunnel_t *t, line_t *l)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    if (ls->pumping || ls->waiting_for_creator || tunnelNotifyPending(t, l, true, kNotifyTurn))
        return true;
    ls->pumping = true;
    if (ls->phase == kTrojanServerPhaseWaitInitial)
    {
        assert(ls->first_payload_seen);
        if (! trojanserverParseInitial(t, l, ls))
            return false;
    }
    if (trojanserverIsUdp(ls))
    {
        if (! drainDatagrams(t, l, ls))
            return false;
    }
    else if (ls->branch == kTrojanServerBranchFallback)
    {
        bool dispatched;
        do
        {
            fallback_replay_result_e result = trojanserverDrainFallbackPayload(t, l, ls, &dispatched);
            if (result == kFallbackReplayRefused)
                tunnelFailLine(t, l);
            if (result != kFallbackReplayOk)
                return false;
        } while (dispatched);
    }
    else if (ls->branch == kTrojanServerBranchTrojan)
    {
        /* CONNECT runs only in the initial input frame. Forward its
         * retained tail before later FIFO input. */
        sbuf_t *out;
        while ((out = bufferqueuePopFront(&ls->pending_up)) != NULL)
            tunnelNextUpstreamPayload(t, l, out);
        assert(bufferreaderLength(&ls->reader) == 0 && bufferreaderEntryCount(&ls->reader) == 0);
        tunnelMakeTransparent(t, l);
        return false;
    }
    ls->pumping = false;
    return true;
}

void trojanserverOnNextEstablished(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls)
{
    if (ls->line_kind == kTrojanServerLineKindUdpRemote)
    {
        line_t *client_l = ls->client_line;
        if (! client_l || ! tunnelDispatchAdmitCallback(client_l, t))
            return;
        ls->phase                     = kTrojanServerPhaseUdpEstablished;
        trojanserver_lstate_t *client = lineGetState(client_l, t);
        if (! client->prev_est_sent)
        {
            client->prev_est_sent = true;
            tunnelPrevDownstreamEst(t, client_l);
        }
        return;
    }
    if (ls->phase == kTrojanServerPhaseTcpConnecting)
        ls->phase = kTrojanServerPhaseTcpEstablished;
    tunnelPrevDownstreamEst(t, l);
}

void trojanserverReconcileSource(tunnel_t *t, trojanserver_lstate_t *client)
{
    if (client->paused_remotes)
        tunnelHoldPressure(t, client->line, true);
    else if (! wloopIsQuiescing(getCurrentWorkerLoop()))
        tunnelReleaseUpstreamInput(t, client->line);
}
