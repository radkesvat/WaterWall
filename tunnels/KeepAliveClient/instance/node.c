#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeKeepAliveClientGet(void)
{
    const char *type_name             = "KeepAliveClient";
    node_t      node_keepaliveclient  = {
              .type                  = stringDuplicate(type_name),
              .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
              .version               = 0001,
              .createHandle          = keepaliveclientTunnelCreate,
              .flags                 = kNodeFlagSupportsSplice,
              .required_padding_left = kKeepAliveFramePrefixSize,
              .layer_group           = kNodeLayer4,
              .layer_group_next_node = kNodeLayer4Stream,
              .layer_group_prev_node = kNodeLayer4Stream,
    };
    return node_keepaliveclient;
}
