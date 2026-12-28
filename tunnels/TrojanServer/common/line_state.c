#include "internal.h"

void trojanserverLinestateInitialize(trojanserver_lstate_t *ls, tunnel_t *t, line_t *l, trojanserver_line_kind_t kind)
{
    *ls = (trojanserver_lstate_t) {.tunnel = t, .line = l, .phase = kTrojanServerPhaseWaitInitial, .line_kind = kind};
}

void trojanserverLinestateDestroy(trojanserver_lstate_t *ls)
{
    fallbackReplayDestroy(&ls->fallback);
    trojanserver_remote_map_t_drop(&ls->udp_remote_lines);
    memoryFree(ls->remote_key);
    memoryFree(ls->auth_username);
    memoryFree(ls->auth_password);
    lineZeroState(ls, sizeof(*ls));
}
