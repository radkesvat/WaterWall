#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeTcpConnectorGet(void)
{
    const char *type_name         = "TcpConnector";
    node_t      node_tcpconnector = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = tcpconnectorTunnelCreate,
             .flags                 = kNodeFlagChainEnd | kNodeFlagSupportsSplice,
             .required_padding_left = 0,
             .layer_group           = kNodeLayer4,
             .layer_group_next_node = kNodeLayerNone,
             .layer_group_prev_node = kNodeLayer4Stream,
             .can_have_next         = false,
             .can_have_prev         = true,
    };
    return node_tcpconnector;
}
