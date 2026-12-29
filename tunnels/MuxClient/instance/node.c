#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeMuxClientGet(void)
{
    const char *type_name      = "MuxClient";
    node_t      node_muxclient = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = muxclientTunnelCreate,
             .flags                 = kNodeFlagSupportsSplice,
             .required_padding_left = kMuxFrameLength * 2, // First child payload may prepend Open and Data frames.
             .layer_group           = kNodeLayer4,
             .layer_group_next_node = kNodeLayer4Stream,
             .layer_group_prev_node = kNodeLayer4Stream,
             .can_have_next         = true,
             .can_have_prev         = true,
    };
    return node_muxclient;
}
