#include "structure.h"

void streamfragmenterTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    streamfragmenterLinestateDestroy(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
