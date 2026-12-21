#include "structure.h"

void streamfragmenterTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    streamfragmenterFlushReady(t, l);
    streamfragmenterLinestateDestroy(t, l);
    tunnelNextUpstreamFinish(t, l);
}
