#include "structure.h"

#include "loggers/network_logger.h"

static void configureTunnelCallbacks(tunnel_t *t)
{
    t->fnInitU    = &realityclientTunnelUpStreamInit;
    t->fnEstU     = &realityclientTunnelUpStreamEst;
    t->fnFinU     = &realityclientTunnelUpStreamFinish;
    t->fnPayloadU = &realityclientTunnelUpStreamPayload;
    t->fnPauseU   = &realityclientTunnelUpStreamPause;
    t->fnResumeU  = &realityclientTunnelUpStreamResume;

    t->fnInitD    = &realityclientTunnelDownStreamInit;
    t->fnEstD     = &realityclientTunnelDownStreamEst;
    t->fnFinD     = &realityclientTunnelDownStreamFinish;
    t->fnPayloadD = &realityclientTunnelDownStreamPayload;
    t->fnPauseD   = &realityclientTunnelDownStreamPause;
    t->fnResumeD  = &realityclientTunnelDownStreamResume;

    t->onChain   = &realityclientTunnelOnChain;
    t->onDestroy = &realityclientTunnelDestroy;
}

static bool initializeInternalTlsClient(tunnel_t *t, node_t *node)
{
    realityclient_tstate_t *ts = tunnelGetState(t);

    ts->tls_settings = cJSON_Duplicate(node->node_settings_json, true);

    if (! nodeConfigureChild(
            &ts->tls_node, nodeTlsClientGet(), node, ".internal-tls-client", kNodeChildLinkOwnerNext, ts->tls_settings))
    {
        LOGF("RealityClient: failed to configure internal TlsClient");
        return false;
    }

    ts->tls_tunnel = tlsclientTunnelCreate(&ts->tls_node);
    if (ts->tls_tunnel == NULL)
    {
        LOGF("RealityClient: failed to create internal TlsClient");
        return false;
    }

    if (! tlsclientTunnelEnableHandshakeTakeover(ts->tls_tunnel, t, realityclientHandshakeReady))
    {
        LOGF("RealityClient: internal TlsClient rejected handshake takeover configuration");
        return false;
    }
    return true;
}

static bool realityclientTunnelstateInitialize(tunnel_t *t, node_t *node)
{
    realityclient_tstate_t *ts       = tunnelGetState(t);
    const cJSON            *settings = node->node_settings_json;

    if (node->hash_next == 0)
    {
        LOGF("RealityClient: a next node is required");
        return false;
    }

    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("RealityClient: 'settings' object is empty or invalid");
        return false;
    }

    return realityV2Configure(settings, "RealityClient", &ts->algorithm, ts->root_key) &&
           initializeInternalTlsClient(t, node);
}

tunnel_t *realityclientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(realityclient_tstate_t), sizeof(realityclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    configureTunnelCallbacks(t);

    if (! realityclientTunnelstateInitialize(t, node))
    {
        realityclientTunnelstateDestroy(tunnelGetState(t));
        tunnelDestroy(t);
        return NULL;
    }

    return t;
}
