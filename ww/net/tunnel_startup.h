#pragma once

#include "line.h"
#include "tunnel.h"
#include "tunnel_flow_advanced.h"

static inline uint8_t tunnelStartupDestinationNeeds(bool inherit_address, bool inherit_port)
{
    return (inherit_address ? kStartupDestinationAddress : 0) | (inherit_port ? kStartupDestinationPort : 0);
}

/* Normal-line selectors that keep the same transport on this line. A
 * refusal leaves the offer intact. The caller owns rollback and close.
 * Converters select input separately before publishing their output. */
WW_MUST_USE static inline uint8_t tunnelSelectAndPublishTransport(tunnel_t *self, line_t *line, uint8_t allowed)
{
    address_context_t *destination = lineGetDestinationAddressContext(line);
    const uint8_t      transport   = lineSelectInputTransport(self, line, allowed);
    if (transport == 0)
        tunnelLogTransportRefusal(self, destination, allowed);
    else
        addresscontextSetTransportOffer(destination, transport);
    return transport;
}

/* A borrowed stream can require a lookup or a reply before its first
 * upload. Opt in at upstream Init, before any possible response. The
 * protocol keeps its deadline and leaves the reply direction available. */
static inline void tunnelStartupHold(tunnel_t *self, line_t *line)
{
    tunnelHoldUpstreamInput(self, line);
}

/* Open after negotiation and any required Init handoff. Return immediately
 * for transparent completion or from an independent root. A continuing
 * protocol in a protected callback can still forward a coalesced wire tail.
 * A consumer hold stops replay, including late arrivals before settlement.
 * Once the source leaves, Finish still follows admitted uploads and takes
 * over cleanup without a completion. */
static inline void tunnelStartupOpen(tunnel_t *self, line_t *line, bool transparent)
{
    tunnelReleaseStartupInputThen(self, line, transparent ? tunnelMakeTransparent : NULL);
}
