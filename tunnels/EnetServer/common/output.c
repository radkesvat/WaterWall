#include "EnetServer/structure.h"

/* Borrow the carrier from prev and create the service line toward next. */
const enet_output_t enetserverOutput = {
    .create_application  = enetserverCreateApplication,
    .application_payload = tunnelNextUpstreamPayload,
    .application_pause   = tunnelNextUpstreamPause,
    .application_resume  = tunnelNextUpstreamResume,
    .carrier_est         = tunnelPrevDownstreamEst,
    .carrier_payload     = tunnelPrevDownstreamPayload,
    .carrier_pause       = tunnelPrevDownstreamPause,
    .carrier_resume      = tunnelPrevDownstreamResume,
};
