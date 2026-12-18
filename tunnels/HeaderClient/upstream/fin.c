#include "structure.h"

void headerclientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    headerclientLinestateDestroy(t, l);
    tunnelNextUpStreamFinish(t, l);
}
