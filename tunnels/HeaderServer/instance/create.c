#include "structure.h"

tunnel_t *headerserverTunnelCreate(node_t *node)
{
    headerserver_tstate_t settings = {0};
    if (! headerserverLoadSettings(&settings, node->node_settings_json))
        return NULL;

    const bool proxy = settings.override_mode == kHeaderServerOverrideModeProxyProtocolSourceFields;
    tunnel_t  *t     = tunnelCreate(node, sizeof(settings), proxy ? sizeof(headerserver_lstate_t) : 0);
    if (t == NULL)
        return NULL;

    *(headerserver_tstate_t *) tunnelGetState(t) = settings;
    t->fnInitU                                   = headerserverTunnelUpstreamInit;
    if (settings.override_mode == kHeaderServerOverrideModeConstant)
    {
        t->startup.provides         = kStartupDestinationPort;
        node->layer_group_prev_node = kNodeLayer4;
        node->layer_group_next_node = kNodeLayer4;
        return t;
    }

    t->startup.needs = kStartupApplication; // Next Init waits for the first header.
    t->fnPayloadU = headerserverTunnelUpstreamPayload;
    t->fnFinishU  = headerserverTunnelUpstreamFinish;
    switch (settings.override_mode)
    {
    case kHeaderServerOverrideModeHeaderPort:
        t->required_input_upstream = kHeaderServerHeaderSize;
        break;
    case kHeaderServerOverrideModeHeaderProtocol:
        t->required_input_upstream = kHeaderServerProtocolHeaderSize;
        break;
    case kHeaderServerOverrideModeLineMark:
        t->required_input_upstream = kLineMarkSize;
        break;
    case kHeaderServerOverrideModeProxyProtocolSourceFields:
        t->required_input_upstream = kHeaderServerProxyProtocolV1MaxHeaderSize;
        t->onLineCleanup           = headerserverCleanup;
        break;
    default:
        assert(false);
    }
    node->layer_group_prev_node = kNodeLayer4Stream;
    node->layer_group_next_node =
        settings.override_mode == kHeaderServerOverrideModeHeaderProtocol ? kNodeLayer4 : kNodeLayer4Stream;
    return t;
}
