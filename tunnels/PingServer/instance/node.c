#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodePingServerGet(void)
{
    const char *type_name       = "PingServer";
    node_t      node_pingserver = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0003,
             .createHandle          = pingserverCreate,
             .flags                 = kNodeFlagNone,
             .required_padding_left = kPingIpv4Overhead,
             .layer_group           = kNodeLayer3,
             .layer_group_next_node = kNodeLayer3,
             .layer_group_prev_node = kNodeLayer3,
             .can_have_next         = true,
             .can_have_prev         = true,
    };
    return node_pingserver;
}
