#include "interface.h"
#include "structure.h"

node_t nodeRealityServerGet(void)
{
    const char *type_name = "RealityServer";
    node_t      node      = {
                  .type                  = stringDuplicate(type_name),
                  .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
                  .version               = 0002,
                  .createHandle          = realityserverTunnelCreate,
                  .flags                 = kNodeFlagBlocksSplice,
                  .required_padding_left = kRealityServerMaxFramePrefixSize,
                  .layer_group           = kNodeLayer4,
                  .layer_group_next_node = kNodeLayer4Stream,
                  .layer_group_prev_node = kNodeLayer4Stream,
                  .can_have_next         = true,
                  .can_have_prev         = true,
    };
    return node;
}
