#include "structure.h"

#include "loggers/network_logger.h"

input_result_t tlsclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *incoming)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    if (ls->takeover_phase == kTlsClientTakeoverDrain || ls->takeover_phase == kTlsClientTakeoverPassthrough)
    {
        inputForward(incoming);
        return kInputReady;
    }

    sbuf_t *buf = inputTake(incoming);
    /* Dispatch starts an ordinary write only after the handshake. Finish
     * and later writes cannot interrupt this slot's synchronous BIO pump. */
    assert(ls->handshake_completed);
    while (sbufGetLength(buf) != 0)
    {
        const int length = (int) min(sbufGetLength(buf), (uint32_t) SSL3_RT_MAX_PLAIN_LENGTH);
        const int n      = SSL_write(ls->ssl, sbufGetRawPtr(buf), length);
        if (UNLIKELY(n <= 0 || ! tlsclientFlushSslOutput(t, l, ls, false)))
        {
            LOGW("TlsClient: failed to encrypt application payload");
            lineReuseBuffer(l, buf);
            tunnelFailLine(t, l);
            return kInputReady;
        }
        sbufShiftRight(buf, n);
    }
    /* The current batch is already handed off. An admission stall can still
     * prevent the transport from accepting the next plaintext input. */
    if (tunnelWriteUpstream(t, l) == kTunnelFlowWaiting)
        tunnelHoldUpstreamInput(t, l);
    lineReuseBuffer(l, buf);
    return kInputReady;
}
