#include "structure.h"

const quic_output_t quicclientOutput = {
    .wire_payload        = tunnelNextUpstreamPayload,
    .application_payload = tunnelPrevDownstreamPayload,
};
