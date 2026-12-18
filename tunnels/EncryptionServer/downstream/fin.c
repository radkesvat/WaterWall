#include "structure.h"

void encryptionserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    encryptionserverLinestateDestroy(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
