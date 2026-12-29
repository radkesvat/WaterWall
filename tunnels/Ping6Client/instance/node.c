#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodePing6ClientGet(void)
{
    const char *type_name        = "Ping6Client";
    node_t      node_ping6client = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = ping6clientCreate,
             .flags                 = kNodeFlagNone,
             .required_padding_left = kPing6WireEncapsulationOverhead,
             .layer_group           = kNodeLayer3,
             .layer_group_next_node = kNodeLayer3,
             .layer_group_prev_node = kNodeLayer3,
             .can_have_next         = true,
             .can_have_prev         = true,
    };
    return node_ping6client;
}
