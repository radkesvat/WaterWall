#include "structure.h"

void preconnectclientLinestateInitialize(preconnectclient_lstate_t *ls, preconnectclient_spare_t *spare)
{
    *ls = (preconnectclient_lstate_t) {.spare = spare};
}

void preconnectclientLinestateDestroy(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->spare == NULL);
    lineZeroState(ls, sizeof(*ls));
}
