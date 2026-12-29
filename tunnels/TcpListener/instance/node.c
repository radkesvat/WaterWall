#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeTcpListenerGet(void)
{
    const char *type_name        = "TcpListener";
    node_t      node_tcplistener = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = tcplistenerTunnelCreate,
             .flags                 = kNodeFlagChainHead | kNodeFlagSupportsSplice,
             .required_padding_left = 0,
             .layer_group           = kNodeLayer4,
             .layer_group_next_node = kNodeLayer4Stream,
             .layer_group_prev_node = kNodeLayerNone,
             .can_have_next         = true,
             .can_have_prev         = false,
    };
    return node_tcplistener;
}
