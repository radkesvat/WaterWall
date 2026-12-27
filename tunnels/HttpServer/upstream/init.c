#include "structure.h"

#include "loggers/network_logger.h"

void httpserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);

    if (httpserverSplitIsEnabled(t))
    {
        httpserverSplitUpstreamInit(t, l);
        return;
    }

    httpserver_tstate_t *ts = tunnelGetState(t);
    httpserver_lstate_t *ls = lineGetState(l, t);

    httpserver_split_worker_t *worker = &ts->split_workers[lineGetWID(l)];
    if (worker->stopping)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    httpserverLinestateInitialize(ls, t, l);
    list_add(&ls->transport_entry, &worker->transports);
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

    /* The wire is discoverable before detection. SETTINGS are connection
     * control. Only a valid request can initialize the service. */
    if (ts->version_mode == kHttpVersionModeHttp2 && ! httpserverTransportEnsureHttp2Session(t, l, ls))
        tunnelCloseFrom(t, l);
}
