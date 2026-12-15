#include "structure.h"

void rdpclientTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    rdpclientAppPause(t, l, true);
}
