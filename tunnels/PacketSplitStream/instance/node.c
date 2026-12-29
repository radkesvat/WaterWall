#include "interface.h"
#include "structure.h"

node_t nodePacketSplitStreamGet(void)
{
    const char *type_name = "PacketSplitStream";
    node_t      node_packetsplitstream = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = packetsplitstreamTunnelCreate,
             .flags                 = kNodeFlagChainEnd,
             .required_padding_left = 0,
        // This node makes its 'down' node its 'next' node, so it can receive packets from the 'down' node.
             .layer_group           = kNodeLayer3,
             .layer_group_next_node = kNodeLayer3,
             .layer_group_prev_node = kNodeLayer3,
             .can_have_next         = true,
             .can_have_prev         = true,
    };
    return node_packetsplitstream;
}
