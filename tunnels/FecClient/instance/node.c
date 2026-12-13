#include "FecClient/interface.h"

node_t nodeFecClientGet(void)
{
    const char *type = "FecClient";
    return (node_t) {.type                  = stringDuplicate(type),
                     .hash_type             = calcHashBytes(type, stringLength(type)),
                     .version               = 1,
                     .createHandle          = fecclientTunnelCreate,
                     .flags                 = kNodeFlagBlocksSplice,
                     .required_padding_left = 0,
                     .layer_group           = kNodeLayer4,
                     .layer_group_next_node = kNodeLayer4Datagram,
                     .layer_group_prev_node = kNodeLayer4Datagram,
                     .can_have_next         = true,
                     .can_have_prev         = true};
}
