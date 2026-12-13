#include "structure.h"

#include "loggers/network_logger.h"

void httpclientTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelPrevDownStreamFinish(t, l);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);

    if (httpclientSplitIsEnabled(t))
    {
        httpclientSplitUpStreamInit(t, l);
        return;
    }

    httpclient_tstate_t *ts = tunnelGetState(t);
    if (httpclientUsesOwnedCarrier(ts))
    {
        httpclientCarrierStart(t, l);
        return;
    }
    httpclientLinestateInitialize(lineGetState(l, t), t, l);
    httpclientStartTransport(t, l);
}

void httpclientStartTransport(tunnel_t *t, line_t *l)
{
    httpclient_tstate_t *ts = tunnelGetState(t);
    httpclient_lstate_t *ls = lineGetState(l, t);

    if (ts->verbose)
    {
        LOGD("HttpClient: starting mode=%d websocket=%s authority_bytes=%zu path_bytes=%zu",
             ts->start_mode,
             boolToTrueFalse(ts->websocket_enabled),
             httpclientLogTextBytes(ts->authority),
             httpclientLogTextBytes(ts->path));
    }

    /* Until next Init returns, input must wait behind the opening headers. */
    if (! lineCallWithRef(l, tunnelNextUpStreamInit, t))
        return;

    lineRef(l);
    bool ok;
    if (ts->start_mode == kHttpClientStartHttp2)
    {
        ls->runtime_proto = kHttpClientRuntimeHttp2;
        ok                = httpclientTransportEnsureHttp2Session(t, l, ls);
    }
    else
    {
        const bool upgrade = ts->start_mode != kHttpClientStartHttp1;
        ls->runtime_proto  = upgrade ? kHttpClientRuntimeWaitUpgrade : kHttpClientRuntimeHttp1;
        ok                 = httpclientTransportSendHttp1RequestHeaders(t, l);
    }
    if (! ok && lineIsAlive(l) && ls->tunnel != NULL)
        httpclientTransportCloseBothDirections(t, l, ls);
    lineUnref(l);
}
