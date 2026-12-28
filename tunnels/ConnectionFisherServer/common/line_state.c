#include "structure.h"

void connectionfisherserverLinestateInitialize(connectionfisherserver_lstate_t *ls)
{
    *ls = (connectionfisherserver_lstate_t) {0};
}

void connectionfisherserverLinestateDestroy(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                          reason;
    connectionfisherserver_lstate_t *ls = lineGetState(l, t);
    lineZeroState(ls, sizeof(*ls));
}
