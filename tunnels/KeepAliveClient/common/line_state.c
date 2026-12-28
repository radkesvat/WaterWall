#include "structure.h"

#include "loggers/network_logger.h"

void keepaliveclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                   reason;
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    if (ls->tunnel != NULL)
        keepaliveclientUntrackLine(t, l);
    assert(ls->ping_item == NULL && ls->pong_deadline_item == NULL);
    lineZeroState(ls, sizeof(*ls));
}
