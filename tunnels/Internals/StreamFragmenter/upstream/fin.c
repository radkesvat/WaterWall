#include "structure.h"

void streamfragmenterTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    streamfragmenterFlushReady(t, l);
    streamfragmenterLinestateDestroy(t, l);
    tunnelNextUpStreamFinish(t, l);
}
