#include "EnetClient/structure.h"

/* Borrow the application line from prev and create the carrier toward next. */
const enet_output_t enetclientOutput = {
    .init_owned          = tunnelNextUpStreamInit,
    .application_est     = tunnelPrevDownStreamEst,
    .application_payload = tunnelPrevDownStreamPayload,
    .application_pause   = tunnelPrevDownStreamPause,
    .application_resume  = tunnelPrevDownStreamResume,
    .application_finish  = tunnelPrevDownStreamFinish,
    .carrier_payload     = tunnelNextUpStreamPayload,
    .carrier_pause       = tunnelNextUpStreamPause,
    .carrier_resume      = tunnelNextUpStreamResume,
    .carrier_finish      = tunnelNextUpStreamFinish,
};
