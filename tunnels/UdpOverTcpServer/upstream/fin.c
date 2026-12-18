#include "structure.h"

void udpovertcpserverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    udpovertcpserverLinestateDestroy(t, l);
    tunnelNextUpStreamFinish(t, l);
}
