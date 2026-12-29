#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeConnectionFisherClientGet(void)
{
    const char *type_name = "ConnectionFisherClient";
    node_t      node      = {
                  .type                  = stringDuplicate(type_name),
                  .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
                  .version               = 0001,
                  .createHandle          = connectionfisherclientTunnelCreate,
                  .flags                 = kNodeFlagSupportsSplice,
                  .required_padding_left = 0,
                  .layer_group           = kNodeLayer4,
                  .layer_group_next_node = kNodeLayer4Stream,
                  .layer_group_prev_node = kNodeLayer4Stream,
                  .can_have_next         = true,
                  .can_have_prev         = true,
    };
    return node;
}
