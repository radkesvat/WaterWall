#include "interface.h"
#include "internal.h"

node_t nodeTrojanServerGet(void)
{
    const char *type_name         = "TrojanServer";
    node_t      node_trojanserver = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = trojanserverTunnelCreate,
             .flags                 = kNodeFlagSupportsSplice,
             .required_padding_left = kTrojanMaxUdpHeaderLen,
             .layer_group           = kNodeLayer4,
             .layer_group_next_node = kNodeLayer4,
             .layer_group_prev_node = kNodeLayer4Stream,
    };
    return node_trojanserver;
}
