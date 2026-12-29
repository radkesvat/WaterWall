#include "interface.h"
#include "internal.h"

#include "loggers/network_logger.h"

node_t nodeTrojanClientGet(void)
{
    const char *type_name         = "TrojanClient";
    node_t      node_trojanclient = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = trojanclientTunnelCreate,
             .flags                 = kNodeFlagSupportsSplice,
             .required_padding_left = kTrojanClientInitialPadding,
             .layer_group           = kNodeLayer4,
             .layer_group_next_node = kNodeLayer4Stream,
             .layer_group_prev_node = kNodeLayer4,
             .can_have_next         = true,
             .can_have_prev         = true,
    };
    return node_trojanclient;
}
