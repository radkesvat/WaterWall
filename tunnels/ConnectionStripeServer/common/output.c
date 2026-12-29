#include "ConnectionStripeServer/structure.h"

static void connectionstripeserverInitOwned(tunnel_t *t, line_t *line)
{
    tunnelNextUpstreamInit(t, line);
}

static void connectionstripeserverEstablishBorrowed(tunnel_t *t, line_t *line)
{
    tunnelPrevDownstreamEst(t, line);
}

static bool connectionstripeserverSendTransport(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    return tunnelSubmitPayload(t, line, false, buf, NULL, NULL) != kTunnelPayloadRefused;
}

static bool connectionstripeserverSendApplication(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    return tunnelSubmitPayload(t, line, true, buf, NULL, NULL) != kTunnelPayloadRefused;
}

/* Incoming transports are borrowed; this node creates the application. */
const stripe_output_t connectionstripeserverOutput = {
    .owned_line_role     = kStripeApplicationLine,
    .init_owned          = connectionstripeserverInitOwned,
    .est_borrowed        = connectionstripeserverEstablishBorrowed,
    .transport_payload   = connectionstripeserverSendTransport,
    .application_payload = connectionstripeserverSendApplication,
};
