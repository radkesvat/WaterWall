#include "structure.h"

/* Child Est is not authorization completion; the TLS peer is
 * never told anything because of it. */
void rdpserverTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}
