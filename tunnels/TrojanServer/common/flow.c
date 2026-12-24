#include "internal.h"
#include "tunnel_admission.h"

bool trojanserverIsUdp(const trojanserver_lstate_t *ls)
{
    return ls->line_kind == kTrojanServerLineKindClient &&
           (ls->phase == kTrojanServerPhaseUdpWaitPacket || ls->phase == kTrojanServerPhaseUdpEstablished);
}

static bool drainDatagrams(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls, bool independent);

/* Allow one worker quantum of datagrams per turn. Keep any suffix in the
 * bounded reader until older handoffs settle. */
static void continueInput(void *userdata)
{
    trojanserver_lstate_t *ls = userdata;
    tunnel_t              *t  = ls->tunnel;
    line_t                *l  = ls->line;
    if (! lineCanStartWork(l, t))
        return;
    /* The backend slot can finish its own handoff while the datagram
     * is still parked at the receiver. Recheck the map after each wake. */
    line_t *pending = NULL;
    c_foreach(i, trojanserver_remote_map_t, ls->udp_remote_lines)
    {
        if (tunnelDeliveryPending(i.ref->second, true))
        {
            pending = i.ref->second;
            break;
        }
    }
    if (pending != NULL || tunnelDispatchHasRunnableEntries(l))
    {
        if (! tunnelAfterLinkedPayload(l, pending, true, &ls->input_ready, continueInput, ls))
            trojanserverCloseLineBidirectional(t, l);
        return;
    }
    discard drainDatagrams(t, l, ls, true);
}

static bool drainDatagrams(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls, bool independent)
{
    /* A legal coalesced read can exceed the other line's entire
     * allowance. Yield between whole datagrams as well as by count. */
    const size_t initial   = bufferreaderLength(&ls->reader);
    unsigned remaining = kTrojanUdpBurst;
    while (bufferreaderLength(&ls->reader) != 0)
    {
        if (ls->pending_udp >= kTrojanUdpBurst ||
            initial - bufferreaderLength(&ls->reader) >= kTunnelPayloadHandoffBytes || remaining-- == 0)
        {
            if (bufferreaderSettle(&ls->reader, kTrojanServerMaxInputCharge) &&
                wloopDefer(getCurrentWorkerLoop(), &ls->input_wake, continueInput, ls))
            {
                /* Leave later input in the queue, where the line's allowance slows its
                 * producer. Finish waits there too, behind datagrams the wire already sent. */
                tunnelPacePayload(t, l, true, &ls->input_ready);
                return true;
            }
            trojanserverCloseLineBidirectional(t, l);
            return false;
        }
        line_t *remote;
        if (! trojanserverDecodeUdp(t, l, ls, &remote))
            return false;
        if (remote == NULL)
            break;
        /* A failed delivery can request client retirement immediately,
         * or queue backend Finish during Init. Do not select another
         * destination while either outcome is outstanding. */
        if (tunnelPayloadShouldYield(remote, true) || (independent && tunnelLinkedDeliveryPending(l, remote, true)))
        {
            if (! lineCanStartWork(l, t))
                return false;
            remaining = 0;
        }
    }
    tunnelUnblockUpstreamPayload(t, l);
    return true;
}

bool trojanserverPump(tunnel_t *t, line_t *l)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    if (ls->pumping || wloopDeferPending(&ls->input_wake) || tunnelFeedbackPending(&ls->input_ready))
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
        if (! drainDatagrams(t, l, ls, false))
            return false;
    }
    else if (ls->branch == kTrojanServerBranchFallback)
    {
        bool dispatched;
        do
        {
            fallback_replay_result_e result = trojanserverDrainFallbackPayload(t, l, ls, &dispatched);
            if (result == kFallbackReplayRefused)
                trojanserverCloseLineBidirectional(t, l);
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
        assert(ls->next_initialized && ls->prev_paused == ls->next_pause_sent);
        assert(bufferreaderLength(&ls->reader) == 0 && bufferreaderEntryCount(&ls->reader) == 0);
        tunnelMakeTransparent(t, l, trojanserverCleanup);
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
        if (! lineCanStartWork(client_l, t))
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

void trojanserverSetPrevPaused(tunnel_t *t, line_t *l, bool paused)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kTrojanServerPhaseClosing)
        return;
    assert(ls->line_kind == kTrojanServerLineKindClient);

    if (trojanserverIsUdp(ls))
    {
        if (ls->prev_paused == paused)
            return;
        ls->prev_paused = paused;
        /* Every backend is another line. No notification can mutate
         * this worker-local map before the pass has returned. */
        c_foreach(i, trojanserver_remote_map_t, ls->udp_remote_lines)
        {
            line_t                *backend = i.ref->second;
            trojanserver_lstate_t *remote  = lineGetState(backend, t);
            if (remote->next_pause_sent == paused || ! lineCanStartWork(backend, t))
                continue;
            remote->next_pause_sent = paused;
            if (paused)
                tunnelNextUpstreamPause(t, backend);
            else
                tunnelNextUpstreamResume(t, backend);
        }
        return;
    }

    /* Remember pre-Init pressure, then relay all notifications, including repeats. */
    ls->prev_paused = paused;
    if (! ls->next_initialized)
        return;
    ls->next_pause_sent = paused;
    if (paused)
        tunnelNextUpstreamPause(t, l);
    else
        tunnelNextUpstreamResume(t, l);
}

void trojanserverReconcileSource(tunnel_t *t, trojanserver_lstate_t *client)
{
    const bool paused = client->paused_remotes != 0;
    if (client->prev_pause_sent == paused)
        return;
    client->prev_pause_sent = paused;
    if (paused)
        tunnelPrevDownstreamPause(t, client->line);
    else if (! wloopIsQuiescing(getCurrentWorkerLoop()))
        tunnelPrevDownstreamResume(t, client->line);
}

void trojanserverSetNextPaused(tunnel_t *t, line_t *l, bool paused)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kTrojanServerPhaseClosing)
        return;
    if (ls->line_kind == kTrojanServerLineKindUdpRemote)
    {
        if (! lineCanStartWork(ls->client_line, t))
            return;
        trojanserver_lstate_t *client = lineGetState(ls->client_line, t);
        if (ls->next_paused != paused)
        {
            ls->next_paused = paused;
            if (paused)
                ++client->paused_remotes;
            else
            {
                assert(client->paused_remotes != 0);
                --client->paused_remotes;
            }
        }
        trojanserverReconcileSource(t, client);
        return;
    }
    if (ls->branch == kTrojanServerBranchFallback)
    {
        fallbackReplayPressure(&ls->fallback, t, l, paused);
        return;
    }
    if (paused)
        tunnelPrevDownstreamPause(t, l);
    else
        tunnelPrevDownstreamResume(t, l);
}
