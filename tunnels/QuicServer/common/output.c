#include "structure.h"

const quic_output_t quicserverOutput = {
    .wire_payload        = tunnelPrevDownStreamPayload,
    .application_payload = tunnelNextUpStreamPayload,
    .application_pause   = tunnelNextUpStreamPause,
    .application_resume  = tunnelNextUpStreamResume,
};
