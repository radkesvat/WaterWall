#include "structure.h"

void halfduplexclientTunnelDownstreamPayload(tunnel_t *t, line_t *child, sbuf_t *buf)
{
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(t, child);
    if (pair->main != NULL && ! pair->ending)
        tunnelPrevDownstreamPayload(t, pair->main, buf);
    else
        lineReuseBuffer(child, buf);
}
