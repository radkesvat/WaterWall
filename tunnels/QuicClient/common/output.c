#include "structure.h"

const quic_output_t quicclientOutput = {
    .wire_payload        = tunnelNextUpstreamPayload,
    .application_payload = tunnelPrevDownstreamPayload,
    .application_pause   = tunnelPrevDownstreamPause,
    .application_resume  = tunnelPrevDownstreamResume,
};
