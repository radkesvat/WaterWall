#include "structure.h"

#include "loggers/network_logger.h"

static void junkdatagramsenderForwardUpstreamEst(tunnel_t *t, line_t *l)
{
    tunnelNextUpstreamEst(t, l);
}

tunnel_t *junkdatagramsenderTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(junkdatagramsender_tstate_t), kLineStateSize);
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &junkdatagramsenderTunnelUpstreamInit;
    t->fnEstU     = &junkdatagramsenderForwardUpstreamEst;
    t->fnFinishU  = &junkdatagramsenderTunnelUpstreamFinish;
    t->fnPayloadU = &junkdatagramsenderTunnelUpstreamPayload;

    t->fnInitD    = &junkdatagramsenderTunnelDownstreamInit;
    t->fnFinishD  = &junkdatagramsenderTunnelDownstreamFinish;
    t->fnPayloadD = &junkdatagramsenderTunnelDownstreamPayload;

    t->onWorkerStop = &junkdatagramsenderTunnelOnWorkerStop;

    junkdatagramsender_tstate_t *ts = tunnelGetState(t);
    if (! junkdatagramsenderLoadSettings(ts, node->node_settings_json))
    {
        tunnelDestroy(t);
        return NULL;
    }

    if (junkdatagramsenderGenerationEnabled(ts))
    {
        node->layer_group_prev_node = kNodeLayer3 | kNodeLayer4Datagram | kNodeLayerSameAsNext;
        node->layer_group_next_node = kNodeLayer3 | kNodeLayer4Datagram | kNodeLayerSameAsPrev;
    }
    return t;
}
