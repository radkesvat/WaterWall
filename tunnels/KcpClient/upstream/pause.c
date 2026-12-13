#include "structure.h"

void kcpclientTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    kcpclientSetReadHold(t, l, true);
}
