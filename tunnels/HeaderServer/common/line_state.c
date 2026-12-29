#include "structure.h"

void headerserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard reason;
    lineZeroState(lineGetState(l, t), sizeof(headerserver_lstate_t));
}
