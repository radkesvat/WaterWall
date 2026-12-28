#include "GnsServer/structure.h"

/* Borrow the carrier from prev and create the service line toward next. */
const gns_output_t gnsserverOutput = {
    .application_payload = tunnelNextUpstreamPayload,
    .carrier_est         = tunnelPrevDownstreamEst,
    .carrier_payload     = tunnelPrevDownstreamPayload,
};
