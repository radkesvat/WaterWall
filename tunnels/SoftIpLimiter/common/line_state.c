#include "structure.h"

void softiplimiterLinestateInitialize(softiplimiter_lstate_t *ls, line_t *l)
{
    *ls = (softiplimiter_lstate_t) {0};
    bufferstreamInitEmpty(&ls->in_stream, lineGetBufferPool(l), 0);
}

void softiplimiterCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                 reason;
    softiplimiter_lstate_t *ls = lineGetState(l, t);
    softiplimiterReleaseLine(t, ls);
    bufferstreamDestroy(&ls->in_stream);
    lineZeroState(ls, sizeof(*ls));
}
