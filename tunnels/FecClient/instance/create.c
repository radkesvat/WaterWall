#include "FecClient/interface.h"
#include "FecCommon/tunnel.h"

tunnel_t *fecclientTunnelCreate(node_t *node)
{
    return fecTunnelCreate(node, kSessionCarrier);
}
