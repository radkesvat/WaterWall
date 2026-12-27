#include "structure.h"

void encryptionclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    encryptionclient_lstate_t *ls = lineGetState(l, t);
    if (! ls->datagram && bufferstreamGetLength(&ls->read_stream))
        tunnelFailLine(t, l);
}
