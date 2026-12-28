#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *headerserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(headerserver_tstate_t), sizeof(headerserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &headerserverTunnelUpstreamInit;
    t->onLineCleanup = headerserverCleanup;
    t->fnPayloadU    = &headerserverTunnelUpstreamPayload;

    headerserver_tstate_t *ts = tunnelGetState(t);
    if (! headerserverLoadSettings(ts, node->node_settings_json))
    {
        tunnelDestroy(t);
        return NULL;
    }

    if (ts->override_mode == kHeaderServerOverrideModeConstant)
    {
        node->layer_group_prev_node = kNodeLayer4;
        node->layer_group_next_node = kNodeLayer4;
    }
    else
    {
        t->fnFinishU = headerserverTunnelUpstreamFinish;
        switch (ts->override_mode)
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
            break;
        default:
            assert(false);
        }
        node->layer_group_prev_node = kNodeLayer4Stream;
        node->layer_group_next_node =
            ts->override_mode == kHeaderServerOverrideModeHeaderProtocol ? kNodeLayer4 : kNodeLayer4Stream;
    }
    return t;
}
