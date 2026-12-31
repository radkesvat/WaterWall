#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeHttpServerGet(void)
{
    const char *type_name       = "HttpServer";
    node_t      node_httpserver = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = httpserverTunnelCreate,
             .flags                 = kNodeFlagBlocksSplice,
             .required_padding_left = kHttpServerRequiredPaddingLeft,
             .layer_group           = kNodeLayer4,
             .layer_group_next_node = kNodeLayer4Stream,
             .layer_group_prev_node = kNodeLayer4Stream,
    };
    return node_httpserver;
}
