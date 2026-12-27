#include "internal.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"

bool trojanserverIsUdp(const trojanserver_lstate_t *ls)
{
    return ls->line_kind == kTrojanServerLineKindClient &&
           (ls->phase == kTrojanServerPhaseUdpWaitPacket || ls->phase == kTrojanServerPhaseUdpEstablished);
}

/* A creator taking one record frees capacity for any destination.
 * Resume from the bounded reader without waiting for already forwarded
 * datagrams at an unrelated (possibly blocked) backend. */
static void continueInput(void *userdata)
{
    trojanserver_lstate_t *ls = userdata;
    trojanserverReconcileSource(ls->tunnel, ls);
    if (ls->pending_udp < kTrojanUdpBurst)
    {
        ls->waiting_for_creator = false;
        discard trojanserverPump(ls->tunnel, ls->line);
    }
}

bool trojanserverScheduleInput(trojanserver_lstate_t *client)
{
    if (tunnelDecide(client->tunnel,
                     client->line,
                     true,
                     kTunnelDecisionReady,
                     false,
                     &client->input_ready,
                     continueInput,
                     client))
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
    if (ls->pumping || ls->waiting_for_creator || tunnelFeedbackPending(&ls->input_ready))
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
        ls->pumping = false;
        /* Later input waits in the queue, where the line's allowance slows
         * its producer. In the reader it would only fill the private limit. */
        tunnelInputHoldSet(
            &ls->input_hold, t, l, true, ls->waiting_for_creator || tunnelFeedbackPending(&ls->input_ready));
        return true;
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
        assert(ls->next_initialized && ls->prev_paused == ls->next_pause_sent);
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
            if (remote->next_pause_sent == paused || ! lineCanStartWork(backend, t) ||
                ! tunnelCanSend(t, backend, true))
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
    tunnelInputHoldPressure(&client->input_hold, t, client->line, true, paused);
}

void trojanserverSetNextPaused(tunnel_t *t, line_t *l, bool paused)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kTrojanServerPhaseClosing)
        return;
    if (ls->line_kind == kTrojanServerLineKindUdpRemote)
    {
        if (! ls->client_line || ! tunnelDispatchAdmitCallback(ls->client_line, t))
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
