#include "../../Internals/paired_streams.h"
#include "internal.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

/* Each active destination contributes once to the carrier hold. Its
 * contribution is removed at detachment even if the wake is canceled. */
static void backendChanged(trojanserver_lstate_t *remote)
{
    tunnel_t              *t      = remote->tunnel;
    line_t                *wire   = remote->client_line;
    if (! wire || ! tunnelDispatchAdmitCallback(wire, t) || ! tunnelCanSend(t, remote->line, true))
        return;
    if (! tunnelNotifyPressure(t, remote->line, true, false))
        return;
    trojanserver_lstate_t *client = lineGetState(wire, t);
    const bool             paused = tunnelConsumerPaused(t, remote->line, true);
    if (remote->next_paused == paused)
        return;
    remote->next_paused = paused;
    if (paused)
        ++client->paused_remotes;
    else
    {
        assert(client->paused_remotes);
        --client->paused_remotes;
    }
    trojanserverReconcileSource(t, client);
}

static void wireChanged(trojanserver_lstate_t *client)
{
    tunnel_t              *t      = client->tunnel;
    const bool             paused = pairedConsumerPaused(t, client->line, false);
    c_foreach(i, trojanserver_remote_map_t, client->udp_remote_lines)
        pairedSourcePressure(t, i.ref->second, false, paused);
}

void trojanserverDetachBackend(tunnel_t *t, trojanserver_lstate_t *remote)
{
    line_t *client_l = remote->client_line;
    if (client_l == NULL)
        return;
    trojanserver_lstate_t *client = lineGetState(client_l, t);
    trojanserver_remote_map_t_iter it = trojanserver_remote_map_t_find(&client->udp_remote_lines, remote->remote_key);
    if (it.ref && it.ref->second == remote->line)
        trojanserver_remote_map_t_erase(&client->udp_remote_lines, remote->remote_key);
    if (! trojanserver_remote_map_t_size(&client->udp_remote_lines))
        tunnelCancelNotify(t, client_l, false, kNotifyPressure);
    tunnelCancelNotify(t, remote->line, true, kNotifyPressure);
    remote->client_line = NULL;
    if (remote->next_paused)
    {
        assert(client->paused_remotes != 0);
        --client->paused_remotes;
    }
    assert(client->pending_udp >= remote->pending_udp);
    client->pending_udp -= remote->pending_udp;
    if (lineCanStartWork(client_l, t) && ! wloopIsQuiescing(getCurrentWorkerLoop()) &&
        ((client->waiting_for_creator && remote->pending_udp) || (remote->next_paused && ! client->paused_remotes)))
        discard trojanserverScheduleInput(client);
    lineUnref(client_l);
}

void trojanserverCloseUdpRemoteLines(tunnel_t *t, trojanserver_lstate_t *client, bool orderly)
{
    /* Detach the entire group before any notification. Each backend owns
     * its key until its queued close or a competing Finish actually runs. */
    c_foreach(i, trojanserver_remote_map_t, client->udp_remote_lines)
    {
        trojanserver_lstate_t *remote = lineGetState(i.ref->second, t);
        assert(remote->client_line == client->line);
        tunnelCancelNotify(t, remote->line, true, kNotifyPressure);
        remote->client_line = NULL;
        remote->phase       = kTrojanServerPhaseClosing;
        /* On orderly Finish the backend still owes its already submitted
         * datagrams. Protocol rejection and forced cleanup cancel the batch. */
        if (! orderly)
            remote->pending_udp = 0;
        lineUnref(client->line);
    }
    c_foreach(i, trojanserver_remote_map_t, client->udp_remote_lines)
    {
        if (orderly)
            tunnelCloseFrom(t, i.ref->second);
        else
            tunnelFailLine(t, i.ref->second);
    }
}

line_t *trojanserverGetOrCreateUdpRemoteLine(tunnel_t *t, line_t *client_l, trojanserver_lstate_t *client,
                                             const socks_address_t *target)
{
    /* The validated SOCKS prefix still contains the original destination.
     * Exclude the datagram length and CRLF from backend identity. */
    assert(target->consumed + kTrojanUdpTrailerLen == bufferreaderHeaderLength(&client->reader));
    trojanserver_remote_key_t lookup  = {.address = *target, .hash = calcHashBytes(client->header, target->consumed)};
    trojanserver_remote_map_t_iter it = trojanserver_remote_map_t_find(&client->udp_remote_lines, &lookup);
    if (it.ref != NULL)
        return lineCanStartWork(it.ref->second, t) && tunnelCanSend(t, it.ref->second, true) ? it.ref->second : NULL;
    trojanserver_remote_key_t *key = memoryAllocate(sizeof(*key));
    *key                           = lookup;
    line_t                *line    = lineCreateForTunnel(t, lineGetWID(client_l));
    trojanserver_lstate_t *remote  = lineGetState(line, t);
    trojanserverLinestateInitialize(remote, t, line, kTrojanServerLineKindUdpRemote);
    remote->client_line = client_l;
    remote->remote_key  = key;
    remote->branch      = kTrojanServerBranchTrojan;
    remote->phase       = kTrojanServerPhaseUdpConnecting;
    lineRef(client_l);
    /* The client already carries this account after earlier authentication layers. */
    lineCopyIngressContext(line, client_l);
    trojanserverApplyDestinationContext(line, target, true);
    trojanserver_remote_map_t_result result = trojanserver_remote_map_t_insert(&client->udp_remote_lines, key, line);
    if (UNLIKELY(! result.inserted))
    {
        remote->client_line = NULL;
        lineUnref(client_l);
        tunnelFailLine(t, line);
        return NULL;
    }
    /* Init and the first body queue behind the carrier frame. Publish
     * the wire's current hold before the new backend can run. */
    tunnelNextUpstreamInit(t, line);
    if (! tunnelCanSend(t, line, true))
    {
        tunnelFailLine(t, line);
        return NULL;
    }
    backendChanged(remote);
    /* A new destination can sample the wire before its queued notification runs.
     * Refresh the whole group only when that sample has changed. */
    if (! tunnelNotifyPending(t, client_l, false, kNotifyPressure) || tunnelPressureChanged(t, client_l, false))
        wireChanged(client);
    else if (tunnelConsumerPaused(t, client_l, false))
        tunnelHoldPressure(t, line, false);
    return line;
}

void trojanserverDeliverDatagram(tunnel_t *t, line_t *l, trojanserver_lstate_t *remote, sbuf_t *buf)
{
    line_t *client_l = remote->client_line;
    assert(remote->pending_udp != 0);
    --remote->pending_udp;
    if (client_l != NULL)
    {
        trojanserver_lstate_t *client = lineGetState(client_l, t);
        assert(client->pending_udp != 0);
        --client->pending_udp;
        if (client->waiting_for_creator && lineCanStartWork(client_l, t))
            discard trojanserverScheduleInput(client);
    }

    /* The backend still owes this datagram after an orderly carrier close.
     * Dispatch recycles it if the destination has already closed. */
    tunnelNextUpstreamPayload(t, l, buf);
}

void trojanserverProgress(tunnel_t *t, line_t *line)
{
    trojanserver_lstate_t *ls = lineGetState(line, t);
    if (ls->line_kind == kTrojanServerLineKindUdpRemote)
    {
        backendChanged(ls);
        return;
    }
    if (tunnelNotified(t, line, false, kNotifyPressure))
        wireChanged(ls);
    // Taking one record on any creator frees a slot for the next destination.
    if (tunnelNotified(t, line, true, kNotifyTurn))
    {
        trojanserverReconcileSource(t, ls);
        if (ls->pending_udp < kTrojanUdpBurst)
        {
            ls->waiting_for_creator = false;
            discard trojanserverPump(t, line);
        }
    }
}
