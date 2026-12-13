#include "FecServer/interface.h"

node_t nodeFecServerGet(void)
{
    const char *type = "FecServer";
    return (node_t) {.type                  = stringDuplicate(type),
                     .hash_type             = calcHashBytes(type, stringLength(type)),
                     .version               = 1,
                     .createHandle          = fecserverTunnelCreate,
                     .flags                 = kNodeFlagBlocksSplice,
                     .required_padding_left = 0,
                     .layer_group           = kNodeLayer4,
                     .layer_group_next_node = kNodeLayer4Datagram,
                     .layer_group_prev_node = kNodeLayer4Datagram,
                     .can_have_next         = true,
                     .can_have_prev         = true};
}
