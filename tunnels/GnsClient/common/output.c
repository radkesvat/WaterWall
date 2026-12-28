#include "GnsClient/structure.h"

/* Borrow the application line from prev and create the carrier toward next. */
const gns_output_t gnsclientOutput = {
    .application_est     = tunnelPrevDownstreamEst,
    .application_payload = tunnelPrevDownstreamPayload,
    .carrier_payload     = tunnelNextUpstreamPayload,
};
