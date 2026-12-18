#include "structure.h"

void preconnectserverLinestateInitialize(preconnectserver_lstate_t *ls, tunnel_t *t, line_t *l)
{
    *ls = (preconnectserver_lstate_t) {.t = t, .l = l};
}

void preconnectserverLinestateDestroy(tunnel_t *t, line_t *l)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->l == l && ls->t == t);
    preconnectserverDetachIdleItem(ls);

    lineZeroState(ls, sizeof(*ls));
}
