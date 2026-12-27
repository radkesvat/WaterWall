#include "structure.h"

#include "loggers/network_logger.h"

static void tlsclientWireReady(void *userdata)
{
    tlsclient_lstate_t *ls = userdata;
    if (! ls->next_paused && ! ls->shaping_producer_paused)
        tunnelStartupPressure(&ls->startup, ls->tunnel, ls->line, false);
}

void tlsclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    if (ls->takeover_phase == kTlsClientTakeoverDrain || ls->takeover_phase == kTlsClientTakeoverPassthrough)
    {
        tunnelNextUpstreamPayload(t, l, buf);
        return;
    }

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
            return;
        }
        sbufShiftRight(buf, n);
    }
    /* A transport can block without Pause. Gate the next plaintext input
     * until it has accepted the current ciphertext and can receive again. */
    if ((tunnelNeighborPayloadBlocked(t, l, true) || tunnelPressurePending(t, l, true)) && tunnelCanSend(t, l, true))
    {
        if (! tunnelDecide(t, l, true, kTunnelDecisionWritable, false, &ls->direct_ready, tlsclientWireReady, ls))
        {
            lineReuseBuffer(l, buf);
            tunnelFailLine(t, l);
            return;
        }
        tunnelStartupPressure(&ls->startup, t, l, true);
    }
    lineReuseBuffer(l, buf);
}
