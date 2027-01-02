#include "interface.h"
#include "structure.h"

node_t nodePacketDuplicatorGet(void)
{
    const char *type = "PacketDuplicator";
    return (node_t) {
        .type                  = stringDuplicate(type),
        .hash_type             = calcHashBytes(type, stringLength(type)),
        .version               = 0001,
        .createHandle          = packetduplicatorTunnelCreate,
        .flags                 = kNodeFlagNone,
        .required_padding_left = 0,
        .layer_group           = kNodeLayer3,
        .layer_group_prev_node = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
    };
}
