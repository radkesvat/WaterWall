#include "structure.h"

void halfduplexclientTunnelDownstreamEst(tunnel_t *t, line_t *child)
{
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(t, child);
    if (pair->main != NULL && ! pair->est_forwarded)
    {
        pair->est_forwarded = true;
        tunnelPrevDownstreamEst(t, pair->main);
    }
}
