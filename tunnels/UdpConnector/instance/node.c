#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeUdpConnectorGet(void)
{
    const char *type_name         = "UdpConnector";
    node_t      node_udpconnector = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = udpconnectorTunnelCreate,
             .flags                 = kNodeFlagChainEnd | kNodeFlagSupportsSplice,
             .required_padding_left = 0,
             .layer_group           = kNodeLayer4,
             .layer_group_next_node = kNodeLayerNone,
             .layer_group_prev_node = kNodeLayer4Datagram,
             .can_have_next         = false,
             .can_have_prev         = true,
    };
    return node_udpconnector;
}
