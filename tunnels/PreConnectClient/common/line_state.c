#include "structure.h"

void preconnectclientLinestateInitialize(preconnectclient_lstate_t *ls, preconnectclient_spare_t *spare)
{
    *ls = (preconnectclient_lstate_t) {.spare = spare};
}

void preconnectclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    discard                    reason;
    if (ls->spare != NULL)
    {
        const bool carrier = ls->spare->carrier == l;
        preconnectclientCloseSpare(ls->spare,
                                   carrier ? kPreConnectClientCloseFromNext : kPreConnectClientCloseFromPrev);
    }
    lineZeroState(ls, sizeof(*ls));
}
