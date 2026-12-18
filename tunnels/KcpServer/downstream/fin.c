#include "structure.h"

void kcpserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    kcpserverFinishService(t, l);
}
