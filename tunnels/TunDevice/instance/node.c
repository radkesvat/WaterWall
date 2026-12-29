#include "interface.h"
#include "structure.h"

#include "loggers/network_logger.h"

#ifdef OS_LINUX
enum
{
    kTunDeviceRequiredLeftPadding = kTunVirtioHeaderSize
};
#else
enum
{
    kTunDeviceRequiredLeftPadding = 0
};
#endif

node_t nodeTunDeviceGet(void)
{
    const char *type_name      = "TunDevice";
    node_t      node_tundevice = {
             .type         = stringDuplicate(type_name),
             .hash_type    = calcHashBytes(type_name, stringLength(type_name)),
             .version      = 0003,
             .createHandle = tundeviceTunnelCreate,
             .flags        = kNodeFlagChainHead | kNodeFlagChainEnd | kNodeFlagSupportsTrustedPacketChecksums |
                 kNodeFlagPacketPayloadEnqueueOnly,
             .required_padding_left = kTunDeviceRequiredLeftPadding,
             .layer_group           = kNodeLayer3,
             .layer_group_next_node = kNodeLayer3,
             .layer_group_prev_node = kNodeLayer3,
             .can_have_next         = true,
             .can_have_prev         = true,
    };
    return node_tundevice;
}
