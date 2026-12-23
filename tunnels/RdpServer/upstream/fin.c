#include "structure.h"

/* Frontend Finish retires the association and closes the owned child through
 * the owner path; nothing is reflected back to the previous node. */
void rdpserverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    rdpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->tunnel != t || ls->is_child)
        return;
    rdpserverLinestateDestroy(ls);
}
