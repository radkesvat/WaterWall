#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeBlackHoleGet(void)
{
    const char *type_name      = "BlackHole";
    node_t      node_blackhole = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = blackholeTunnelCreate,
             .flags                 = kNodeFlagChainEnd | kNodeFlagNoChain | kNodeFlagSupportsSplice,
             .required_padding_left = 0,
             .layer_group           = kNodeLayerAnything,
             .layer_group_next_node = kNodeLayerNone,
             .layer_group_prev_node = kNodeLayerAnything,
             .can_have_next         = false,
             .can_have_prev         = true,
             .is_adapter            = true,
    };
    return node_blackhole;
}
