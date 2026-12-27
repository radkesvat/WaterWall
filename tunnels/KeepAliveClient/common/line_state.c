#include "structure.h"

#include "loggers/network_logger.h"

void keepaliveclientLinestateInitialize(keepaliveclient_lstate_t *ls, line_t *l, bool splice_output)
{
    *ls = (keepaliveclient_lstate_t) {.line = l};
    spliceframereaderInit(
        &ls->input, lineGetBufferPool(l), kKeepAliveFramePrefixSize, 0, kKeepAliveReadChargeLimit, splice_output);
}

void keepaliveclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                   reason;
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    if (ls->tunnel != NULL)
        keepaliveclientUntrackLine(t, l);
    assert(ls->ping_item == NULL && ls->pong_deadline_item == NULL);
    spliceframereaderDestroy(&ls->input);
    lineZeroState(ls, sizeof(*ls));
}
