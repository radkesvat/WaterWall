#include "structure.h"

void headerclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard reason;
    if (t->lstate_size != 0)
        lineZeroState(lineGetState(l, t), sizeof(headerclient_lstate_t));
}
