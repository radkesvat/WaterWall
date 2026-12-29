#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeObfuscatorServerGet(void)
{
    const char *type_name     = "ObfuscatorServer";
    node_t      node_obfuscatorserver = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = obfuscatorserverTunnelCreate,
             .flags                 = kNodeFlagBlocksSplice,
             .required_padding_left = kObfuscatorTlsRecordHeaderSize,
             .layer_group           = kNodeLayerAnything,
             .layer_group_next_node = kNodeLayerSameAsPrev,
             .layer_group_prev_node = kNodeLayerSameAsNext,
             .can_have_next         = true,
             .can_have_prev         = true,
    };
    return node_obfuscatorserver;
}
