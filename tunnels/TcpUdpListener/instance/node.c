#include "interface.h"
#include "structure.h"

node_t nodeTcpUdpListenerGet(void)
{
    const char *type_name = "TcpUdpListener";
    node_t      node      = {
                  .type                  = stringDuplicate(type_name),
                  .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
                  .version               = 0001,
                  .createHandle          = tcpudplistenerTunnelCreate,
                  .flags                 = kNodeFlagChainHead | kNodeFlagSupportsSplice,
                  .required_padding_left = 0,
                  .layer_group           = kNodeLayer4,
                  .layer_group_next_node = kNodeLayer4,
                  .layer_group_prev_node = kNodeLayerNone,
                  .can_have_next         = true,
                  .can_have_prev         = false,
                  .is_adapter            = true,
    };
    return node;
}
