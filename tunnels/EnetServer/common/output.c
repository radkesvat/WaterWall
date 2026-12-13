#include "EnetServer/structure.h"

/* Borrow the carrier from prev and create the service line toward next. */
const enet_output_t enetserverOutput = {
    .create_application  = enetserverCreateApplication,
    .init_owned          = tunnelNextUpStreamInit,
    .application_est     = tunnelNextUpStreamEst,
    .application_payload = tunnelNextUpStreamPayload,
    .application_pause   = tunnelNextUpStreamPause,
    .application_resume  = tunnelNextUpStreamResume,
    .application_finish  = tunnelNextUpStreamFinish,
    .carrier_est         = tunnelPrevDownStreamEst,
    .carrier_payload     = tunnelPrevDownStreamPayload,
    .carrier_pause       = tunnelPrevDownStreamPause,
    .carrier_resume      = tunnelPrevDownStreamResume,
    .carrier_finish      = tunnelPrevDownStreamFinish,
};
