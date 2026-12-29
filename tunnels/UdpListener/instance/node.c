#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeUdpListenerGet(void)
{
    const char *type_name     = "UdpListener";
    node_t      node_udplistener = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = udplistenerTunnelCreate,
             .flags                 = kNodeFlagChainHead | kNodeFlagSupportsSplice,
             .required_padding_left = 0,
             .layer_group           = kNodeLayerAnything,
             .layer_group_next_node = kNodeLayer3 | kNodeLayer4Datagram,
             .layer_group_prev_node = kNodeLayerNone,
             .can_have_next         = true,
             .can_have_prev         = false,
    };
    return node_udplistener;
}
