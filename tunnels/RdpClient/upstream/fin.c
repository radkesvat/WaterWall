#include "structure.h"

/* Application Finish: retire the association and close the owned carrier
 * through the owner path; nothing is reflected toward the previous node. */
void rdpclientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    rdpclient_lstate_t *ls = lineGetState(l, t);
    if (ls->tunnel != t || ls->is_carrier)
        return;
    rdpclientLinestateDestroy(ls);
}
