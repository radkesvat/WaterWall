#include "structure.h"

void encryptionserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    encryptionserverLinestateDestroy(t, l);
    tunnelNextUpstreamFinish(t, l);
}
