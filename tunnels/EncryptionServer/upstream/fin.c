#include "structure.h"

void encryptionserverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    encryptionserverLinestateDestroy(t, l);
    tunnelNextUpStreamFinish(t, l);
}
