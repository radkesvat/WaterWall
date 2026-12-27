#include "structure.h"

#include "loggers/network_logger.h"

static void junkdatagramsenderForwardUpstreamEst(tunnel_t *t, line_t *l)
{
    tunnelNextUpstreamEst(t, l);
}

static void junkdatagramsenderCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard reason;
    junkdatagramsenderLinestateDestroy(lineGetState(l, t));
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

    t->onLineCleanup = junkdatagramsenderCleanup;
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
