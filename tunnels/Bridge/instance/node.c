#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeBridgeGet(void)
{
    const char *type_name     = "Bridge";
    node_t      node_bridge   = {
               .type                  = stringDuplicate(type_name),
               .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
               .version               = 0001,
               .createHandle          = bridgeTunnelCreate,
               .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd | kNodeFlagSupportsSplice,
               .required_padding_left = 0,
               .layer_group           = kNodeLayerAnything,
               .layer_group_next_node = kNodeLayerAnything,
               .layer_group_prev_node = kNodeLayerAnything,
               .can_have_next         = true,
               .can_have_prev         = true,
    };
    return node_bridge;
}
