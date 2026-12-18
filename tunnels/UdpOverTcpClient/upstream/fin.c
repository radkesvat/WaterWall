#include "structure.h"

void udpovertcpclientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    udpovertcpclientLinestateDestroy(t, l);
    tunnelNextUpStreamFinish(t, l);
}
