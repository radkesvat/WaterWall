#include "internal.h"

/* Only the remote holds a link reference. Clear both links before
 * requesting peer cleanup or returning its pressure permission. */
void vlessserverCleanup(tunnel_t *t, line_t *l)
{
    vlessserver_lstate_t *ls       = lineGetState(l, t);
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
        tunnelCloseFrom(t, remote_l, vlessserverCleanup);
    if (client_l != NULL)
    {
        /* The client remains usable after backend loss. Resume queues
         * behind this retirement and may install another backend. */
        if (lineCanStartWork(client_l, t))
            vlessserverReconcileUdpSourcePermission(t, client_l);
        lineUnref(client_l);
    }
}

void vlessserverCloseLineFromUpstream(tunnel_t *t, line_t *l)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVlessServerPhaseFallback)
    {
        vlessserverCloseFallbackFromUpstream(t, l, ls);
        return;
    }
    const bool tcp = ls->phase == kVlessServerPhaseTcp;
    vlessserverCleanup(t, l);
    if (tcp)
        tunnelNextUpstreamFinish(t, l);
}

void vlessserverCloseLineFromDownstream(tunnel_t *t, line_t *l)
{
    const vlessserver_lstate_t *ls     = lineGetState(l, t);
    const bool                  client = ls->line_kind == kVlessServerLineKindClient;
    vlessserverCleanup(t, l);
    if (client)
        tunnelPrevDownstreamFinish(t, l);
}

void vlessserverCloseLineBidirectional(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t, l, vlessserverCleanup);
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
