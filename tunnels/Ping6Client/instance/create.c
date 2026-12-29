#include "structure.h"

tunnel_t *ping6clientCreate(node_t *node)
{
    return ping6NodeCreate(node, kPing6Client);
}
