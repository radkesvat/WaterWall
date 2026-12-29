#include "Template/interface.h"

node_t nodeTemplateGet(void)
{
    const char *type_name = "Template";
    return (node_t) {
        .type                  = stringDuplicate(type_name),
        .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
        .version               = 1,
        .createHandle          = templateTunnelCreate,
        .flags                 = kNodeFlagStreamRelay,
        .required_padding_left = 0,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayer4,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
}
