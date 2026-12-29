#include "structure.h"

void realityclientLinestateInitialize(realityclient_lstate_t *ls)
{
    *ls = (realityclient_lstate_t) {.phase = kRealityClientPhaseTlsHandshake};
}

void realityclientLinestateDestroy(realityclient_lstate_t *ls)
{
    lineZeroState(ls, sizeof(*ls));
}
