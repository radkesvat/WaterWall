#include "Template/interface.h"

tunnel_t *templateTunnelCreate(node_t *node)
{
    return tunnelCreate(node, 0, 0);
}
