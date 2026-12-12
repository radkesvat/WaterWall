#include "structure.h"

void tlsclientTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);

    // Raw transport close is directional: free TLS resources without
    // SSL_shutdown(), so no close_notify response is generated.
    bool forward_downstream = ! ls->upstream_finished;
    tlsclientLinestateDestroy(ls);
    if (forward_downstream)
    {
        tunnelPrevDownStreamFinish(t, l);
    }
}
