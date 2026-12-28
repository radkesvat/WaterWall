#include "structure.h"

tunnel_t *streamfragmenterTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(streamfragmenter_tstate_t), sizeof(streamfragmenter_lstate_t));
    if (t == NULL)
        return NULL;
    if (! streamfragmenterLoadSettings(tunnelGetState(t), node->node_settings_json))
    {
        tunnelDestroy(t);
        return NULL;
    }
    const streamfragmenter_tstate_t *ts = tunnelGetState(t);
    if (ts->tls_hello_fragment && ts->scope && ts->cut_count && ts->bypass_chance < 100)
    {
        /* The first four handshake bytes decide whether to gather the
         * complete hello. Each can occupy its own five-byte TLS envelope. */
        t->required_input_upstream = kStreamFragmenterMaxWireHeader;
        for (uint8_t i = 0; i < ts->cut_count; ++i)
        {
            if (ts->cuts[i].chance && ts->cuts[i].offset < kStreamFragmenterMaxHello)
            {
                t->required_input_upstream = kStreamFragmenterMaxWire;
                break;
            }
        }
    }
    t->fnInitU    = streamfragmenterTunnelUpstreamInit;
    t->fnPayloadU = streamfragmenterTunnelUpstreamPayload;
    t->fnFinishU  = streamfragmenterTunnelUpstreamFinish;
    t->onLineCleanup = streamfragmenterCleanup;
    t->fnEstD     = streamfragmenterTunnelDownstreamEst;
    t->onRetryUpstream = streamfragmenterDrain;
    return t;
}
