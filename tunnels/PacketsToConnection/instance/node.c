#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

/*
 * The mirror image of ConnectionToPackets: raw layer-3 packets enter on the
 * previous side and a layer-4 connection leaves on the next side, so this node
 * belongs to both layer groups rather than to "anything". Being a kNodeLayer3
 * member is what makes its chain a packet chain and gets per-worker packet lines
 * allocated for it.
 */
node_t nodePacketsToConnectionGet(void)
{
    const char *type_name = "PacketsToConnection";
    node_t      node_ptc  = {
              .type                  = stringDuplicate(type_name),
              .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
              .version               = 0003,
              .createHandle          = ptcTunnelCreate,
              .flags                 = kNodeFlagSupportsTrustedPacketChecksums,
              .required_padding_left = 0,
              .layer_group           = kNodeLayer3 | kNodeLayer4,
              .layer_group_next_node = kNodeLayer4,
              .layer_group_prev_node = kNodeLayer3,
              .can_have_next         = true,
              .can_have_prev         = true,
    };
    return node_ptc;
}
