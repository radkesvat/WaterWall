#include "FecCommon/tunnel.h"
#include "FecServer/interface.h"

tunnel_t *fecserverTunnelCreate(node_t *node)
{
    return fecTunnelCreate(node, kSessionApplication);
}
