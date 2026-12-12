#include "structure.h"

void preconnectclientLinestateInitialize(preconnectclient_lstate_t *ls, preconnectclient_spare_t *spare)
{
    *ls = (preconnectclient_lstate_t) {.spare = spare};
}

void preconnectclientLinestateDestroy(preconnectclient_lstate_t *ls)
{
    lineZeroState(ls, sizeof(*ls));
}
