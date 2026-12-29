#include "interface.h"
#include "internal.h"

node_t nodeVlessServerGet(void)
{
    const char *type_name        = "VlessServer";
    node_t      node_vlessserver = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = vlessserverTunnelCreate,
             .flags                 = kNodeFlagSupportsSplice,
             .required_padding_left = kVlessResponseLen + kVlessUdpHeaderLen,
             .layer_group           = kNodeLayer4,
             .layer_group_next_node = kNodeLayer4,
             .layer_group_prev_node = kNodeLayer4Stream,
             .can_have_next         = true,
             .can_have_prev         = true,
    };
    return node_vlessserver;
}
