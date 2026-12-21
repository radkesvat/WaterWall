#include "GnsClient/structure.h"

/* Borrow the application line from prev and create the carrier toward next. */
const gns_output_t gnsclientOutput = {
    .application_est     = tunnelPrevDownstreamEst,
    .application_payload = tunnelPrevDownstreamPayload,
    .application_pause   = tunnelPrevDownstreamPause,
    .application_resume  = tunnelPrevDownstreamResume,
    .carrier_payload     = tunnelNextUpstreamPayload,
    .carrier_pause       = tunnelNextUpstreamPause,
    .carrier_resume      = tunnelNextUpstreamResume,
};
