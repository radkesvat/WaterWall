#include "internal.h"

void vlessserverLinestateInitialize(vlessserver_lstate_t *ls, tunnel_t *t, line_t *l, vlessserver_line_kind_t kind)
{
    *ls = (vlessserver_lstate_t) {
        .tunnel      = t,
        .line        = l,
        .user_handle = userHandleEmpty(),
        .phase       = kVlessServerPhaseWaitInitial,
        .line_kind   = kind,
    };
}

void vlessserverLinestateDestroy(vlessserver_lstate_t *ls)
{
    addresscontextReset(&ls->udp_target);
    fallbackReplayDestroy(&ls->fallback);
    if (ls->auth_username != NULL)
    {
        memoryFree(ls->auth_username);
    }
    if (ls->auth_password != NULL)
    {
        memoryFree(ls->auth_password);
    }
    lineZeroState(ls, sizeof(*ls));
}
