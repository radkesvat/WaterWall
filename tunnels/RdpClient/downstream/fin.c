#include "structure.h"

void rdpclientTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    rdpclientCarrierFinish(t, l);
}
