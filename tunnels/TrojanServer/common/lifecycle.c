#include "internal.h"

static void cleanupLine(tunnel_t *t, line_t *l, bool orderly)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    ls->phase = kTrojanServerPhaseClosing;
    if (ls->line_kind == kTrojanServerLineKindUdpRemote)
        trojanserverDetachBackend(t, ls);
    else
        trojanserverCloseUdpRemoteLines(t, ls, orderly);
    trojanserverLinestateDestroy(ls);
}

void trojanserverCleanup(tunnel_t *t, line_t *l)
{
    cleanupLine(t, l, false);
}

void trojanserverCloseLineFromUpstream(tunnel_t *t, line_t *l)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    if (ls->branch == kTrojanServerBranchFallback)
    {
        trojanserverCloseFallbackFromUpstream(t, l, ls);
        return;
    }
    const bool tcp = ls->next_initialized;
    cleanupLine(t, l, ! l->aborting);
    if (tcp)
        tunnelNextUpstreamFinish(t, l);
}

void trojanserverCloseLineFromDownstream(tunnel_t *t, line_t *l)
{
    const trojanserver_lstate_t *ls     = lineGetState(l, t);
    const bool                   client = ls->line_kind == kTrojanServerLineKindClient;
    trojanserverCleanup(t, l);
    if (client)
        tunnelPrevDownstreamFinish(t, l);
}

void trojanserverCloseLineBidirectional(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t, l, trojanserverCleanup);
}

void trojanserverTunnelstateDestroy(trojanserver_tstate_t *ts)
{
    if (ts->user_controller_tunnel != NULL)
    {
        tunnelOwnedChildDestroy(ts->user_controller_tunnel);
        ts->user_controller_tunnel = NULL;
    }

    nodeClearChild(&ts->user_controller_node);

    for (uint32_t i = 0; i < ts->user_count; ++i)
    {
        memoryZero(ts->users[i].sha224, sizeof(ts->users[i].sha224));
        memoryFree(ts->users[i].username);
        memoryFree(ts->users[i].password);
    }
    memoryFree(ts->users);

    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}
