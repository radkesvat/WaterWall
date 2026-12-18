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

void keepaliveserverLinestateDestroy(tunnel_t *t, line_t *l)
{
    keepaliveserver_lstate_t *ls = lineGetState(l, t);
    spliceframereaderDestroy(&ls->input);
    lineZeroState(ls, sizeof(*ls));
}
