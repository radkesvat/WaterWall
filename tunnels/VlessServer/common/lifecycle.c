#include "internal.h"

/* A retiring fixed destination leaves unassigned input with the
 * association. Recheck the live member after the old callback returns. */
static void remoteRetired(void *userdata)
{
    vlessserver_lstate_t *client = userdata;
    vlessserverReconcileUdpSourcePermission(client->tunnel, client->line);
    if (client->waiting_for_remote)
    {
        client->waiting_for_remote = false;
        discard vlessserverDrainUdpPackets(client->tunnel, client->line, client);
    }
}

/* Only the remote holds a link reference. Clear both links before
 * requesting peer cleanup or returning its pressure permission. */
void vlessserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    vlessserver_lstate_t *ls       = lineGetState(l, t);
    if (! ls->line)
        return; // Transport refusal before parser construction.
    const bool            orderly  = ls->orderly_finish && reason == kLineCleanupNormal;
    line_t               *client_l = ls->client_line;
    line_t               *remote_l = ls->udp_remote_line;
    if (client_l != NULL)
    {
        vlessserver_lstate_t *client = lineGetState(client_l, t);
        assert(client->udp_remote_line == l);
        client->udp_remote_line    = NULL;
        client->udp_backend_paused = false;
    }
    else if (remote_l != NULL)
    {
        vlessserver_lstate_t *remote = lineGetState(remote_l, t);
        assert(remote->client_line == l);
        remote->client_line = NULL;
        remote->phase       = kVlessServerPhaseClosing;
        lineUnref(l);
    }
    vlessserverLinestateDestroy(ls);

    if (remote_l != NULL)
    {
        if (orderly)
            tunnelCloseFrom(t, remote_l);
        else
            tunnelFailLine(t, remote_l);
    }
    if (client_l != NULL)
    {
        vlessserver_lstate_t *client = lineGetState(client_l, t);
        if (lineCanStartWork(client_l, t) && ! wloopIsQuiescing(getCurrentWorkerLoop()) &&
            (client->waiting_for_remote || client->udp_source_pause_sent) &&
            ! tunnelDecide(
                t, client_l, true, kTunnelDecisionReady, false, &client->remote_ready, remoteRetired, client))
            tunnelFailLine(t, client_l);
        lineUnref(client_l);
    }
}

void vlessserverTunnelstateDestroy(vlessserver_tstate_t *ts)
{
    if (ts->user_controller_tunnel != NULL)
    {
        tunnelOwnedChildDestroy(ts->user_controller_tunnel);
        ts->user_controller_tunnel = NULL;
    }

    nodeClearChild(&ts->user_controller_node);

    for (uint32_t i = 0; i < ts->user_count; ++i)
    {
        memoryFree(ts->users[i].username);
    }
    memoryFree(ts->users);
    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}
