#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeKcpClientGet(void)
{
    const char *type_name      = "KcpClient";
    node_t      node_kcpclient = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = kcpclientTunnelCreate,
             .flags                 = kNodeFlagBlocksSplice,
             .required_padding_left = kKcpFrameHeaderSize,
             .layer_group           = kNodeLayer4,
             .layer_group_next_node = kNodeLayer4Datagram,
             .layer_group_prev_node = kNodeLayer4Stream,
    };
    return node_kcpclient;
}
