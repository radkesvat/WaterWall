#include "structure.h"

void headerserverLinestateInitialize(headerserver_lstate_t *ls, line_t *l)
{
    *ls = (headerserver_lstate_t) {0};
    bufferstreamInitEmpty(&ls->read_stream, lineGetBufferPool(l), 0);
}

void headerserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                reason;
    headerserver_lstate_t *ls = lineGetState(l, t);

    bufferstreamDestroy(&ls->read_stream);
    lineZeroState(ls, sizeof(*ls));
}
