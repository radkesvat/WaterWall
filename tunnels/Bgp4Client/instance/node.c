#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeBgp4ClientGet(void)
{
    const char *type_name = "Bgp4Client";
    node_t      node      = {
                  .type                  = stringDuplicate(type_name),
                  .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
                  .version               = 0001,
                  .createHandle          = bgp4clientTunnelCreate,
                  .flags                 = kNodeFlagSupportsSplice,
                  .required_padding_left = kBgp4ClientRequiredPaddingLeft,
                  .layer_group           = kNodeLayer4,
                  .layer_group_next_node = kNodeLayer4Stream,
                  .layer_group_prev_node = kNodeLayer4Stream,
                  .can_have_next         = true,
                  .can_have_prev         = true,
    };
    return node;
}
