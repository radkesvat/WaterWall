#include "structure.h"

void softiplimiterTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    softiplimiterLinestateDestroy(t, l);
    tunnelNextUpStreamFinish(t, l);
}
