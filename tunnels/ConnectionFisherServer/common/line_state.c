#include "structure.h"

void connectionfisherserverLinestateInitialize(connectionfisherserver_lstate_t *ls, line_t *l)
{
    *ls = (connectionfisherserver_lstate_t) {0};
    bufferstreamInitEmpty(&ls->in_stream, lineGetBufferPool(l), 0);
}

void connectionfisherserverLinestateDestroy(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                          reason;
    connectionfisherserver_lstate_t *ls = lineGetState(l, t);
    bufferstreamDestroy(&ls->in_stream);
    lineZeroState(ls, sizeof(*ls));
}
