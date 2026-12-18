#include "structure.h"

void streamfragmenterTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    streamfragmenterLinestateDestroy(t, l);
    tunnelNextUpStreamFinish(t, l);
}
