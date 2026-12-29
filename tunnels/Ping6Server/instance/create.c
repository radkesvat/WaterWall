#include "structure.h"

tunnel_t *ping6serverCreate(node_t *node)
{
    return ping6NodeCreate(node, kPing6Server);
}
