#include "structure.h"

void obfuscatorserverLinestateInitialize(obfuscatorserver_lstate_t *ls, line_t *l)
{
    ls->read_stream = bufferstreamCreate(lineGetBufferPool(l), 0);
}

void obfuscatorserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                    reason;
    obfuscatorserver_lstate_t *ls = lineGetState(l, t);
    bufferstreamDestroy(&ls->read_stream);
    lineZeroState(ls, sizeof(*ls));
}
