#include "internal.h"

void vlessclientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    const vlessclient_lstate_t *ls = lineGetState(l, t);
    /* A local close can clear the application slot before notifying its owner.
     * Closing the separate carrier can reenter this side in the meantime. */
    if (ls->phase == kVlessClientPhaseClosed)
        return;
    vlessclientCloseLine(t, l, kVlessClientCloseFromPrev);
}
