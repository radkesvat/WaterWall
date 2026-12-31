#include "RtmpClient/structure.h"

tunnel_t *rtmpclientTunnelCreate(node_t *node)
{
    rtmp_settings_t settings = {0};
    if (! rtmpValidateSettingsObject(node) || ! rtmpReadClientUrl(node, &settings) ||
        ! rtmpReadCommonSettings(node, &settings))
    {
        return NULL;
    }
    return rtmpTunnelCreate(node, &settings, kSessionCarrier, rtmpclientTunnelUpstreamInit);
}
