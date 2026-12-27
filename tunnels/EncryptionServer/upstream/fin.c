#include "structure.h"

void encryptionserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    encryptionserver_lstate_t *ls = lineGetState(l, t);
    if (! ls->datagram && bufferstreamGetLength(&ls->read_stream))
        tunnelFailLine(t, l);
}
