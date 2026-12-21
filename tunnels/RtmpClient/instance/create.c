#include "RtmpClient/structure.h"

tunnel_t *rtmpclientTunnelCreate(node_t *node)
{
    rtmp_settings_t settings = {0};
    if (! rtmpValidateSettingsObject(node) || ! rtmpReadClientUrl(node, &settings) ||
        ! rtmpReadCommonSettings(node, &settings))
    {
        return NULL;
    }
    tunnel_t *t = rtmpTunnelCreate(node, &settings, kRtmpClientRole, &rtmpclientOutput);
    if (t == NULL)
    {
        return NULL;
    }

    t->fnInitU    = rtmpclientTunnelUpstreamInit;
    t->fnPayloadU = rtmpclientTunnelUpstreamPayload;
    t->fnFinishU  = rtmpclientTunnelUpstreamFinish;
    t->fnPauseU   = rtmpclientTunnelUpstreamPause;
    t->fnResumeU  = rtmpclientTunnelUpstreamResume;
    t->fnEstD     = rtmpclientTunnelDownstreamEst;
    t->fnPayloadD = rtmpclientTunnelDownstreamPayload;
    t->fnFinishD  = rtmpclientTunnelDownstreamFinish;
    t->fnPauseD   = rtmpclientTunnelDownstreamPause;
    t->fnResumeD  = rtmpclientTunnelDownstreamResume;
    return t;
}
