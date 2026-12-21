#include "structure.h"

void kcpserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    kcpserverFinishService(t, l);
}
