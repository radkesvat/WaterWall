#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeTesterServerGet(void)
{
    const char *type_name          = "TesterServer";
    node_t      node_testerserver  = {
              .type                  = stringDuplicate(type_name),
              .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
              .version               = 0001,
              .createHandle          = testerserverTunnelCreate,
              .flags                 = kNodeFlagChainEnd,
              .required_padding_left = 0,
              .layer_group           = kNodeLayerAnything,
              .layer_group_next_node = kNodeLayerNone,
              .layer_group_prev_node = kNodeLayerAnything,
              .can_have_next         = false,
              .can_have_prev         = true,
    };
    return node_testerserver;
}
