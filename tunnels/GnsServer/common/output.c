#include "GnsServer/structure.h"

/* Borrow the carrier from prev and create the service line toward next. */
const gns_output_t gnsserverOutput = {
    .application_payload = tunnelNextUpStreamPayload,
    .application_pause   = tunnelNextUpStreamPause,
    .application_resume  = tunnelNextUpStreamResume,
    .carrier_est         = tunnelPrevDownStreamEst,
    .carrier_payload     = tunnelPrevDownStreamPayload,
    .carrier_pause       = tunnelPrevDownStreamPause,
    .carrier_resume      = tunnelPrevDownStreamResume,
};
