#include "structure.h"

void realityclientLinestateInitialize(realityclient_lstate_t *ls, buffer_pool_t *pool)
{
    *ls = (realityclient_lstate_t) {.phase = kRealityClientPhaseTlsHandshake};
    bufferstreamInitEmpty(&ls->read_stream, pool, kRealityClientMaxFramePrefixSize);
    bufferstreamInitEmpty(&ls->handoff_stream, pool, 0);
}

void realityclientLinestateDestroy(realityclient_lstate_t *ls)
{
    tunnelCancelFeedback(&ls->startup.release);
    bufferstreamDestroy(&ls->read_stream);
    bufferstreamDestroy(&ls->handoff_stream);
    lineZeroState(ls, sizeof(*ls));
}
