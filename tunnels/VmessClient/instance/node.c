#include "interface.h"
#include "internal.h"

#include "loggers/network_logger.h"

node_t nodeVmessClientGet(void)
{
    const char *type_name        = "VmessClient";
    node_t      node_vmessclient = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = vmessclientTunnelCreate,
             .flags                 = kNodeFlagBlocksSplice,
             .required_padding_left = 0,
             .layer_group           = kNodeLayer4,
             .layer_group_next_node = kNodeLayer4Stream,
             .layer_group_prev_node = kNodeLayer4,
             .can_have_next         = true,
             .can_have_prev         = true,
    };
    return node_vmessclient;
}
