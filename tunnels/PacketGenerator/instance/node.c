#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodePacketGeneratorGet(void)
{
    const char *type_name            = "PacketGenerator";
    node_t      node_packetgenerator = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = packetgeneratorTunnelCreate,
             .flags                 = kNodeFlagChainHead | kNodeFlagSingleton,
             .required_padding_left = 0,
             .layer_group           = kNodeLayer3,
             .layer_group_next_node = kNodeLayer3,
             .layer_group_prev_node = kNodeLayerNone,
             .can_have_next         = true,
             .can_have_prev         = false,
             .is_adapter            = true,
    };
    return node_packetgenerator;
}

