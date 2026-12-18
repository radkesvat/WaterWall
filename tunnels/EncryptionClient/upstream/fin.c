#include "structure.h"

void encryptionclientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    encryptionclientLinestateDestroy(t, l);
    tunnelNextUpStreamFinish(t, l);
}
