#include "RtmpClient/structure.h"

static void rtmpclientSetApplicationPressure(tunnel_t *t, line_t *l, bool paused)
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

static void rtmpclientSetCarrierPressure(tunnel_t *t, line_t *l, bool paused)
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

const rtmp_output_t rtmpclientOutput = {
    .wire_payload         = tunnelNextUpstreamPayload,
    .application_payload  = tunnelPrevDownstreamPayload,
    .carrier_pressure     = rtmpclientSetCarrierPressure,
    .application_pressure = rtmpclientSetApplicationPressure,
};
