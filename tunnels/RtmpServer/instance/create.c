#include "RtmpServer/structure.h"

tunnel_t *rtmpserverTunnelCreate(node_t *node)
{
    rtmp_settings_t settings = {0};
    if (! rtmpValidateSettingsObject(node) || ! rtmpReadCommonSettings(node, &settings))
    {
        return NULL;
    }
    tunnel_t *t = rtmpTunnelCreate(node, &settings, kRtmpServerRole);
    if (t == NULL)
    {
        return NULL;
    }

    t->fnInitU    = rtmpserverTunnelUpstreamInit;
    t->fnPayloadU = rtmpserverTunnelUpstreamPayload;
    t->fnFinishU  = rtmpserverTunnelUpstreamFinish;
    t->fnEstD     = rtmpserverTunnelDownstreamEst;
    t->fnPayloadD = rtmpserverTunnelDownstreamPayload;
    t->fnFinishD  = rtmpserverTunnelDownstreamFinish;
    return t;
}
