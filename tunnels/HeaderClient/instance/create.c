#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *headerclientTunnelCreate(node_t *node)
{
    headerclient_tstate_t settings = {0};
    if (! headerclientLoadSettings(&settings, node->node_settings_json))
    {
        return NULL;
    }

    const bool snapshot_header = settings.data_mode == kHeaderClientDataModeSourceProtocol ||
                                 settings.data_mode == kHeaderClientDataModeDestinationProtocol ||
                                 settings.data_mode == kHeaderClientDataModeLineMark;
    if (settings.data_mode == kHeaderClientDataModeDestinationProtocol)
        node->layer_group_prev_node = kNodeLayer4;
    tunnel_t *t =
        tunnelCreate(node, sizeof(headerclient_tstate_t), snapshot_header ? sizeof(headerclient_lstate_t) : 0);
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &headerclientTunnelUpstreamInit;
    t->fnPayloadU = &headerclientTunnelUpstreamPayload;
    if (snapshot_header)
    {
        t->onLineCleanup = headerclientCleanup;
    }

    *(headerclient_tstate_t *) tunnelGetState(t) = settings;
    if (settings.data_mode != kHeaderClientDataModeConstant &&
        settings.data_mode != kHeaderClientDataModeDestinationProtocol &&
        ! (settings.data_mode == kHeaderClientDataModeLineMark && settings.has_configured_mark))
        t->startup.needs = kStartupApplication;
    return t;
}
