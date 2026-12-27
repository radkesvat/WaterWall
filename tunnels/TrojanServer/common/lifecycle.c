#include "internal.h"

void trojanserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    if (! ls->line)
        return; // Transport refusal before parser construction.
    ls->phase = kTrojanServerPhaseClosing;
    if (ls->line_kind == kTrojanServerLineKindUdpRemote)
        trojanserverDetachBackend(t, ls);
    else
        trojanserverCloseUdpRemoteLines(t, ls, reason == kLineCleanupNormal && ls->orderly_finish);
    trojanserverLinestateDestroy(ls);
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
