#include "structure.h"

const quic_output_t quicclientOutput = {
    .wire_payload        = tunnelNextUpStreamPayload,
    .application_payload = tunnelPrevDownStreamPayload,
    .application_pause   = tunnelPrevDownStreamPause,
    .application_resume  = tunnelPrevDownStreamResume,
};
