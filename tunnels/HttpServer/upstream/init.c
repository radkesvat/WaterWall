#include "structure.h"

#include "loggers/network_logger.h"

void httpserverTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelPrevDownStreamFinish(t, l);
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
    if (ts->version_mode == kHttpServerVersionModeHttp1)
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

    lineRef(l);

    if (ts->version_mode != kHttpServerVersionModeHttp1)
    {
        /* Next Init precedes protocol detection. Select independent lifetimes
         * now, including HTTP/1 accepted by a version=both configuration. */
        ls->line_role = kHttpServerLineWire;
        if (ts->version_mode == kHttpServerVersionModeHttp2 && ! httpserverTransportPrepareHttp2Session(t, l, ls))
        {
            httpserverWireClose(t, l, true);
            lineUnref(l);
            return;
        }
        discard httpserverServiceStart(t, l);
        lineUnref(l);
        return;
    }

    if (! lineCallWithRef(l, tunnelNextUpStreamInit, t))
    {
        lineUnref(l);
        return;
    }

    if (ls->line == NULL)
    {
        lineUnref(l);
        return;
    }

    lineUnref(l);
}
