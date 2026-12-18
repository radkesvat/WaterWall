#include "structure.h"

void headerserverLinestateInitialize(headerserver_lstate_t *ls, line_t *l)
{
    *ls = (headerserver_lstate_t) {0};
    bufferstreamInitEmpty(&ls->read_stream, lineGetBufferPool(l), 0);
}

void headerserverLinestateDestroy(tunnel_t *t, line_t *l)
{
    headerserver_lstate_t *ls = lineGetState(l, t);

    bufferstreamDestroy(&ls->read_stream);
    lineZeroState(ls, sizeof(*ls));
}
