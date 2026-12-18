#include "structure.h"

void udpovertcpserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    udpovertcpserverLinestateDestroy(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
