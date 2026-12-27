#include "ConnectionStripeClient/structure.h"

static void connectionstripeclientInitOwned(tunnel_t *t, line_t *line)
{
    tunnelNextUpstreamInit(t, line);
}

static void connectionstripeclientEstablishBorrowed(tunnel_t *t, line_t *line)
{
    tunnelPrevDownstreamEst(t, line);
}

static bool connectionstripeclientSendTransport(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    return tunnelSubmitPayload(t, line, true, buf, NULL, NULL) != kTunnelPayloadRefused;
}

static bool connectionstripeclientSendApplication(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    return tunnelSubmitPayload(t, line, false, buf, NULL, NULL) != kTunnelPayloadRefused;
}

static void connectionstripeclientPauseApplication(tunnel_t *t, line_t *line)
{
    tunnelPrevDownstreamPause(t, line);
}

static void connectionstripeclientResumeApplication(tunnel_t *t, line_t *line)
{
    tunnelPrevDownstreamResume(t, line);
}

/* The application is borrowed; this node creates every transport. */
const stripe_output_t connectionstripeclientOutput = {
    .owned_line_role     = kStripeTransportLine,
    .init_owned          = connectionstripeclientInitOwned,
    .est_borrowed        = connectionstripeclientEstablishBorrowed,
    .transport_payload   = connectionstripeclientSendTransport,
    .application_payload = connectionstripeclientSendApplication,
    .application_pause   = connectionstripeclientPauseApplication,
    .application_resume  = connectionstripeclientResumeApplication,
};
