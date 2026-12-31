#include "structure.h"

tunnel_t *quicclientTunnelCreate(node_t *node)
{
    const cJSON         *json = node->node_settings_json;
    quic_node_settings_t settings;
    if (! quicReadCommonSettings(node, &settings))
    {
        return NULL;
    }

    settings.engine.is_client = true;
    if (! quicReadString(json, "sni", &settings.engine.sni, true) ||
        ! quicReadString(json, "ca-file", &settings.engine.ca_file, false) ||
        ! quicReadBoolean(json, "verify", &settings.engine.verify))
    {
        return NULL;
    }

    tunnel_t *t = tunnelCreate(node, sizeof(quicclient_tstate_t), sizeof(quicclient_lstate_t));
    if (t == NULL)
    {
        return NULL;
    }
    if (! quicConfigureTunnel(t, &settings, &quicclientOutput))
    {
        tunnelDestroy(t);
        return NULL;
    }

    t->onProtocolProgress = quicProtocolProgress;
    t->onLineCleanup    = quicSlotDestroy;
    t->fnInitU          = quicclientTunnelUpstreamInit;
    t->fnPayloadU       = quicclientTunnelUpstreamPayload;
    t->fnPayloadD       = quicclientTunnelDownstreamPayload;
    t->fnFinishU        = quicclientTunnelUpstreamFinish;
    t->fnFinishD        = quicclientTunnelDownstreamFinish;
    t->fnEstD           = quicclientTunnelDownstreamEst;
    t->onQuiesceRequest = quicclientTunnelOnQuiesceRequest;
    t->onWorkerQuiesce  = quicclientTunnelOnWorkerQuiesce;
    t->onWorkerStop     = quicclientTunnelOnWorkerStop;
    t->onDestroy        = quicclientTunnelDestroy;
    t->separate_input_lines = true;
    t->startup.copies_destination = true;
    return t;
}
