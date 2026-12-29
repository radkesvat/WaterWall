#include "structure.h"

#include "loggers/network_logger.h"

static const char *bridgePairName(const node_t *node)
{
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(node->node_settings_json, "pair"));
}

tunnel_t *bridgeTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(bridge_tstate_t), 0);
    if (! t)
    {
        return NULL;
    }

    t->fnInitU         = &bridgeTunnelUpstreamInit;
    t->fnEstU          = &bridgeTunnelUpstreamEst;
    t->fnFinishU       = &bridgeTunnelUpstreamFinish;
    t->fnPayloadU      = &bridgeTunnelUpstreamPayload;
    t->fnPacketPauseU  = &bridgeTunnelUpstreamPause;
    t->fnPacketResumeU = &bridgeTunnelUpstreamResume;

    t->fnInitD         = &bridgeTunnelDownstreamInit;
    t->fnEstD          = &bridgeTunnelDownstreamEst;
    t->fnFinishD       = &bridgeTunnelDownstreamFinish;
    t->fnPayloadD      = &bridgeTunnelDownstreamPayload;
    t->fnPacketPauseD  = &bridgeTunnelDownstreamPause;
    t->fnPacketResumeD = &bridgeTunnelDownstreamResume;

    t->onDescribe = &bridgeTunnelDescribe;

    const char *pair_node_name = bridgePairName(node);
    if (pair_node_name == NULL)
    {
        LOGF("Bridge: \"pair\" is not provided in json");
        tunnelDestroy(t);
        return NULL;
    }

    node_t *pair_node = nodemanagerGetConfigNodeByName(node->node_manager_config, pair_node_name);
    if (pair_node == NULL)
    {
        LOGF("Bridge: pair node \"%s\" not found", pair_node_name);
        tunnelDestroy(t);
        return NULL;
    }

    if (pair_node == node || node->type == NULL || pair_node->type == NULL || pair_node->hash_type != node->hash_type ||
        stringCompare(pair_node->type, node->type) != 0)
    {
        LOGF("Bridge: pair node \"%s\" must name a distinct Bridge node", pair_node_name);
        tunnelDestroy(t);
        return NULL;
    }

    const char *back = bridgePairName(pair_node);
    if (back == NULL || stringCompare(back, node->name) != 0)
    {
        LOGF("Bridge: pair configuration for node \"%s\" is not reciprocal", node->name);
        tunnelDestroy(t);
        return NULL;
    }

    bridge_tstate_t *state = tunnelGetState(t);
    state->pair_node       = pair_node;

    return t;
}
