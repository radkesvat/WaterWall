#include "structure.h"

void tcplistenerTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    // The listener owns the line. Its read loop already starts after Init submission.
    discard t;
    discard l;
}
