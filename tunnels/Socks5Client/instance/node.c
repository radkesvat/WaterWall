#include "interface.h"
#include "internal.h"

#include "loggers/network_logger.h"

node_t nodeSocks5ClientGet(void)
{
    const char *type_name         = "Socks5Client";
    node_t      node_socks5client = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = socks5clientTunnelCreate,
             .flags                 = kNodeFlagSupportsSplice,
             .required_padding_left = kSocks5ClientUdpHeaderMaxLen,
             .layer_group           = kNodeLayer4,
             .layer_group_next_node = kNodeLayer4,
             .layer_group_prev_node = kNodeLayer4,
             .can_have_next         = true,
             .can_have_prev         = true,
    };
    return node_socks5client;
}
