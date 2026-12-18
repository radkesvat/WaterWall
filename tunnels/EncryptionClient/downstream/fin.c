#include "structure.h"

void encryptionclientTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    encryptionclientLinestateDestroy(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
