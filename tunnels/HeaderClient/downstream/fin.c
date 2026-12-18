#include "structure.h"

void headerclientTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    headerclientLinestateDestroy(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
