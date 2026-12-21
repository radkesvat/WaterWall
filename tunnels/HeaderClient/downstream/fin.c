#include "structure.h"

void headerclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    headerclientLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
