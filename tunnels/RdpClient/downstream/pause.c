#include "structure.h"

void rdpclientTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    rdpclientCarrierPause(t, l, true);
}
