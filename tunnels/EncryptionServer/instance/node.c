#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

node_t nodeEncryptionServerGet(void)
{
    const char *type_name             = "EncryptionServer";
    node_t      node_encryptionserver = {
             .type                  = stringDuplicate(type_name),
             .hash_type             = calcHashBytes(type_name, stringLength(type_name)),
             .version               = 0001,
             .createHandle          = encryptionserverTunnelCreate,
             .flags                 = kNodeFlagBlocksSplice,
             .required_padding_left = kEncryptionFramePrefixSize,
             .layer_group           = kNodeLayer4,
             .layer_group_next_node = kNodeLayer4,
             .layer_group_prev_node = kNodeLayer4,
             .can_have_next         = true,
             .can_have_prev         = true,
    };
    return node_encryptionserver;
}
