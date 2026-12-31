#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeObfuscatorClientGet(void)
{
    const char *type_name     = "ObfuscatorClient";
    node_t      node_obfuscatorclient = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = obfuscatorclientTunnelCreate,
             .flags                 = kNodeFlagBlocksSplice,
             .required_padding_left = kObfuscatorTlsRecordHeaderSize,
             .layer_group           = kNodeLayerAnything,
             .layer_group_next_node = kNodeLayerSameAsPrev,
             .layer_group_prev_node = kNodeLayerSameAsNext,
    };
    return node_obfuscatorclient;
}
