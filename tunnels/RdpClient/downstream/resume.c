#include "structure.h"

void rdpclientTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    rdpclientCarrierPause(t, l, false);
}
