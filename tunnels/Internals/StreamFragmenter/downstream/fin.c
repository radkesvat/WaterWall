#include "structure.h"

void streamfragmenterTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    streamfragmenterLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
