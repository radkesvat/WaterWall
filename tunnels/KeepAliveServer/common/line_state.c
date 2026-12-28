#include "structure.h"

#include "loggers/network_logger.h"

void keepaliveserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                   reason;
    keepaliveserver_lstate_t *ls = lineGetState(l, t);
    lineZeroState(ls, sizeof(*ls));
}
