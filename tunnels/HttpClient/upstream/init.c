#include "structure.h"

#include "loggers/network_logger.h"

void httpclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);

    if (httpclientSplitIsEnabled(t))
    {
        httpclientSplitUpstreamInit(t, l);
        return;
    }

    httpclient_tstate_t *ts = tunnelGetState(t);
    if (httpclientUsesOwnedCarrier(ts))
    {
        httpclientCarrierStart(t, l);
        return;
    }
    httpclient_lstate_t *ls = lineGetState(l, t);
    httpclientLinestateInitialize(ls, t, l);
    if (! httpclientUsesHttp2(ts) && (ts->websocket_enabled || ts->start_mode == kHttpClientStartRawUpgrade))
        tunnelStartupHold(&ls->startup, t, l);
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

    /* An owned carrier Init can still be queued. Publish its association
     * first and submit all opening bytes through the same ordered edge. */
    tunnelNextUpstreamInit(t, l);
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
    if (! ok)
        httpclientTransportCloseBothDirections(t, l, ls);
    else
        httpclientUpdateRead(ls);
}
