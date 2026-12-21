#include "structure.h"

void encryptionserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    encryptionserverLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
