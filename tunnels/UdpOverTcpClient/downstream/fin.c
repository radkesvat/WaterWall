#include "structure.h"

void udpovertcpclientTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    udpovertcpclientLinestateDestroy(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
