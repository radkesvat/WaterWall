#include "structure.h"

void obfuscatorclientLinestateInitialize(obfuscatorclient_lstate_t *ls, line_t *l)
{
    ls->read_stream = bufferstreamCreate(lineGetBufferPool(l), 0);
}

void obfuscatorclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                    reason;
    obfuscatorclient_lstate_t *ls = lineGetState(l, t);
    bufferstreamDestroy(&ls->read_stream);
    lineZeroState(ls, sizeof(*ls));
}
