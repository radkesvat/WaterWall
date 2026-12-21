#include "structure.h"

const quic_output_t quicserverOutput = {
    .wire_payload        = tunnelPrevDownstreamPayload,
    .application_payload = tunnelNextUpstreamPayload,
    .application_pause   = tunnelNextUpstreamPause,
    .application_resume  = tunnelNextUpstreamResume,
};
