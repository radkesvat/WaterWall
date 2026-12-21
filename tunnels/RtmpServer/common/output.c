#include "RtmpServer/structure.h"

static void rtmpserverSetApplicationPressure(tunnel_t *t, line_t *l, bool paused)
{
    if (paused)
    {
        tunnelNextUpstreamPause(t, l);
    }
    else
    {
        tunnelNextUpstreamResume(t, l);
    }
}

static void rtmpserverSetCarrierPressure(tunnel_t *t, line_t *l, bool paused)
{
    if (paused)
    {
        tunnelPrevDownstreamPause(t, l);
    }
    else
    {
        tunnelPrevDownstreamResume(t, l);
    }
}

const rtmp_output_t rtmpserverOutput = {
    .wire_payload         = tunnelPrevDownstreamPayload,
    .application_payload  = tunnelNextUpstreamPayload,
    .carrier_pressure     = rtmpserverSetCarrierPressure,
    .application_pressure = rtmpserverSetApplicationPressure,
};
