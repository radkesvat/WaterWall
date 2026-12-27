#include "structure.h"

#include "loggers/network_logger.h"

void keepaliveserverLinestateInitialize(keepaliveserver_lstate_t *ls, line_t *l, bool splice_output)
{
    *ls = (keepaliveserver_lstate_t) {0};
    spliceframereaderInit(&ls->input,
                          lineGetBufferPool(l),
                          kKeepAliveServerFramePrefixSize,
                          0,
                          kKeepAliveServerReadChargeLimit,
                          splice_output);
}

void keepaliveserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                   reason;
    keepaliveserver_lstate_t *ls = lineGetState(l, t);
    spliceframereaderDestroy(&ls->input);
    lineZeroState(ls, sizeof(*ls));
}
