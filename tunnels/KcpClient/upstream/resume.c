#include "structure.h"

void kcpclientTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    kcpclientSetReadHold(t, l, false);
}
