#include "structure.h"

#include "loggers/network_logger.h"

void httpserverTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l, NULL);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);

    if (httpserverSplitIsEnabled(t))
    {
        httpserverSplitUpStreamInit(t, l);
        return;
    }

    httpserver_tstate_t *ts = tunnelGetState(t);
    httpserver_lstate_t *ls = lineGetState(l, t);

    httpserverLinestateInitialize(ls, t, l);
    if (ts->version_mode == kHttpVersionModeHttp1)
    {
        ls->runtime_proto = kHttpServerRuntimeHttp1;
    }

    if (ts->verbose)
    {
        LOGD("HttpServer: line init version-mode=%d websocket=%s upgrade=%s",
             ts->version_mode,
             boolToTrueFalse(ts->websocket_enabled),
             boolToTrueFalse(ts->enable_upgrade));
    }

    if (ts->version_mode == kHttpVersionModeHttp1)
    {
        /* A greeting cannot be framed before the request. Keep both
         * handshake readers running when another client follows us. */
        tunnelBlockDownstreamPayload(t, l);
        tunnelNextUpStreamInit(t, l);
        return;
    }

    /* Next Init precedes protocol detection. Select independent lifetimes
     * now, including HTTP/1 accepted by a version=both configuration. */
    ls->line_role = kHttpServerLineWire;
    if (ts->version_mode == kHttpVersionModeHttp2 && ! httpserverTransportPrepareHttp2Session(t, l, ls))
    {
        httpserverWireClose(t, l, true);
        return;
    }
    httpserverServiceStart(t, l);
}
