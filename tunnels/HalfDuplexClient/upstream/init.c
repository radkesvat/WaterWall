#include "structure.h"

void halfduplexclientTunnelUpstreamInit(tunnel_t *t, line_t *main)
{
    address_context_t *destination = lineGetDestinationAddressContext(main);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, main);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);

    // Both child Inits queue behind this main-line callback. A child can
    // finish before the other Init runs, so publish both roles first.
    halfduplexclient_tstate_t *ts = tunnelGetState(t);
    halfduplexclient_pair_t   *pair = halfduplexclientCreatePair(t, main);
    const wid_t wid = lineGetWID(main);
    pair->upload                    = lineCreateForTunnel(t, wid);
    pair->download                  = lineCreateForTunnel(t, wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(pair->upload), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(pair->download), IP_PROTO_TCP);
    halfduplexclientSetPair(t, pair->upload, pair);
    halfduplexclientSetPair(t, pair->download, pair);
    tunnelSelectUpstreamInit(t, pair->upload, ts->upload_tunnel);
    tunnelSelectUpstreamInit(t, pair->download, ts->download_tunnel);
    halfduplexclientBindPair(pair);
}
