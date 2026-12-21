#include "structure.h"

void udplistenerTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    udplistenerRequireCurrentLineWorker(l, "downstream Est");
    discard t;
}
