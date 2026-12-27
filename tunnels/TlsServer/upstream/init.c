#include "structure.h"

#include "loggers/network_logger.h"

void tlsserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    tlsserver_tstate_t *ts = tunnelGetState(t);
    tlsserver_lstate_t *ls = lineGetState(l, t);

    address_context_t *destination = lineGetDestinationAddressContext(l);
    const uint8_t      transport   = addresscontextSelectTransport(destination, kAddressContextTransportTcp);
    if (transport == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);

    if (ts->verbose)
    {
        LOGD("TlsServer: worker %u initializing TLS server line", (unsigned int) lineGetWID(l));
    }

    if (! tlsserverLinestateInitialize(
            ls, ts->threadlocal_ssl_contexts[lineGetWID(l)], lineGetBufferPool(l), &ts->record_shaping, ts->verbose))
    {
        LOGE("TlsServer: failed to initialize per-line OpenSSL state");
        tunnelCloseFrom(t, l);
        return;
    }

    ls->tunnel = t;
    ls->line   = l;

    if (! tlsserverArmHandshakeDeadline(t, l, ls))
    {
        // neither the protected nor the fallback branch has been initialized yet, so only the previous side
        // may be closed here
        LOGE("TlsServer: failed to arm the handshake deadline, closing this line");
        tlsserverCloseLineFatal(t, l);
        return;
    }

    /* The protected branch starts only once the final flight has been submitted.
     * Until then both the fallback decision and service admission belong here. */
    if (ts->verbose)
        LOGD("TlsServer: worker %u waiting for TLS negotiation", (unsigned int) lineGetWID(l));
}
