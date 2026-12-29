#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeStreamToPacketsGet(void)
{
    const char *type_name     = "StreamToPackets";
    node_t      node_streamtopackets = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = streamtopacketsTunnelCreate,
             .flags                 = kNodeFlagNone,
             .required_padding_left = 0,
             .layer_group           = kNodeLayer3 | kNodeLayer4,
             .layer_group_next_node = kNodeLayer3,
             .layer_group_prev_node = kNodeLayer4,
             .can_have_next         = true,
             .can_have_prev         = true,
    };
    return node_streamtopackets;
}
