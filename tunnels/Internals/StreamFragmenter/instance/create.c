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
    t->fnInitU    = streamfragmenterTunnelUpstreamInit;
    t->fnPayloadU = streamfragmenterTunnelUpstreamPayload;
    t->fnFinishU  = streamfragmenterTunnelUpstreamFinish;
    t->fnFinishD  = streamfragmenterTunnelDownstreamFinish;
    t->fnEstD     = streamfragmenterTunnelDownstreamEst;
    t->fnPauseD   = streamfragmenterTunnelDownstreamPause;
    t->fnResumeD  = streamfragmenterTunnelDownstreamResume;
    return t;
}
