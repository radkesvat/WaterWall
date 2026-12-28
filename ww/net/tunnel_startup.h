#pragma once

#include "tunnel.h"
#include "tunnel_flow_advanced.h"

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
