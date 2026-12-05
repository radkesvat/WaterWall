#include "internal.h"

void trojanclientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    const trojanclient_lstate_t *ls = lineGetState(l, t);
    /* A local close can clear the application slot before notifying its owner.
     * Closing the separate carrier can reenter this side in the meantime. */
    if (ls->phase == kTrojanClientPhaseClosed)
        return;
    trojanclientCloseLine(t, l, kTrojanClientCloseFromPrev);
}
