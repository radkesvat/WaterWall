#include "RtmpServer/interface.h"
#include "rtmp_tunnel.h"

tunnel_t *rtmpserverTunnelCreate(node_t *node)
{
    rtmp_settings_t settings = {0};
    if (! rtmpValidateSettingsObject(node) || ! rtmpReadCommonSettings(node, &settings))
    {
        return NULL;
    }
    return rtmpTunnelCreate(node, &settings, kSessionApplication, rtmpserverTunnelUpstreamInit);
}
