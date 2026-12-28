#include "TrojanCommon/input.h"
#include "internal.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

bool trojanserverIsUdp(const trojanserver_lstate_t *ls)
{
    return ls->line_kind == kTrojanServerLineKindClient &&
           (ls->phase == kTrojanServerPhaseUdpWaitPacket || ls->phase == kTrojanServerPhaseUdpEstablished);
}

void trojanserverScheduleInput(trojanserver_lstate_t *client)
{
    tunnel_t *t     = client->tunnel;
    line_t   *l     = client->line;
    bool      drain = tunnelFinishIsDeferred(t, l);
    if (drain ? ! tunnelDispatchHasTime(l) : ! tunnelDispatchAdmitCallback(l, t))
        return;
    if (! tunnelRequestTurn(t, l, true, drain))
        tunnelFailLine(t, l);
}

input_result_t trojanserverDrainUdp(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls, stream_input_t *stream,
                                    bool finishing)
{
    streamDiscardEmpty(stream);
    const size_t initial   = streamAvailable(stream);
    unsigned remaining = kTrojanUdpBurst;
    while (streamAvailable(stream))
    {
        socks_address_t              target;
        hash_t                       hash;
        uint16_t                     length;
        const socks_address_result_t result = trojanPeekUdp(stream, &target, &length, &hash);
        if (result == kSocksAddressNeedMore)
            break;
        if (result == kSocksAddressInvalid)
        {
            if (finishing)
                tunnelFailLine(t, l);
            else
                tunnelCloseFrom(t, l);
            return kInputReady;
        }
        if (ls->pending_udp == kTrojanUdpBurst)
        {
            ls->waiting_for_creator = true;
            return kInputBlocked;
        }
        if (! remaining || initial - streamAvailable(stream) >= kTunnelPayloadHandoffBytes)
        {
            if (finishing)
                trojanserverScheduleInput(ls);
            else
                tunnelYieldInput(t, l, true);
            return kInputBlocked;
        }
        sbuf_t *body = trojanTakeUdp(l, stream, &target, length);
        if (! body)
            return kInputReady;
        --remaining;
        line_t *remote = trojanserverGetOrCreateUdpRemoteLine(t, l, ls, &target, hash);
        if (! remote)
        {
            /* Never assign a sealed key's datagram to a future replacement. */
            lineReuseBuffer(l, body);
            continue;
        }
        ls->phase = kTrojanServerPhaseUdpEstablished;
        ++ls->pending_udp;
        trojanserver_lstate_t *destination = lineGetState(remote, t);
        ++destination->pending_udp;
        /* The backend creator observes admission on its own line. Init and
         * any remembered pressure precede this handoff. */
        tunnelUpstreamPayload(t, remote, body);
    }
    return kInputReady;
}

void trojanserverFinishUdp(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls)
{
    stream_input_t *stream = inputStream(tunnelInput(t, l, true));
    if (trojanserverDrainUdp(t, l, ls, stream, true) == kInputBlocked || l->aborting)
        return;
    if (streamAvailable(stream))
    {
        tunnelFailLine(t, l);
        return;
    }
    ls->orderly_finish = true;
    tunnelCompleteFinish(t, l);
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
