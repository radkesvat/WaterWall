#include "structure.h"

void softiplimiterTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    softiplimiterLinestateDestroy(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
