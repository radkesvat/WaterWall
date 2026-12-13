#include "structure.h"

#include "loggers/network_logger.h"

void reverseserverTunnelUpStreamPayload(tunnel_t *t, line_t *reverse_line, sbuf_t *buf)
{
    reverseserver_lstate_t *reverse_state = lineGetState(reverse_line, t);
    if (reverse_state->phase == kReverseHalfDraining || reverse_state->phase == kReverseHalfClosed)
    {
        lineReuseBuffer(reverse_line, buf);
        return;
    }
    if (reverse_state->phase == kReverseHalfPaired)
    {
        reverseserverForwardPairedPayload(t, reverse_line, buf);
        return;
    }

    reverseserver_tstate_t       *ts           = tunnelGetState(t);
    reverseserver_worker_state_t *worker_state = &ts->workers[lineGetWID(reverse_line)];
    buf                                        = sbufEnsureOrdinary(lineGetBufferPool(reverse_line), buf);
    if (reverse_state->phase == kReverseHalfOpening)
    {
        const uint32_t count = min(sbufGetLength(buf), ts->handshake_length - reverse_state->handshake_read);
        /* Compare every fragment, but reveal no match result before the complete handshake arrives. */
        reverse_state->handshake_mismatch |=
            ! wCryptoEqual(sbufGetRawPtr(buf), ts->handshake_bytes + reverse_state->handshake_read, count);
        reverse_state->handshake_read += count;
        sbufShiftRight(buf, count);
        if (reverse_state->handshake_read != ts->handshake_length)
        {
            lineReuseBuffer(reverse_line, buf);
            return;
        }
        if (reverse_state->handshake_mismatch)
        {
            LOGD("ReverseServer: invalid reverse handshake");
            lineReuseBuffer(reverse_line, buf);
            reverseserverCloseLine(t, reverse_line);
            return;
        }
        reverseserverEnterWaiting(&worker_state->reverse_links, reverse_state);
    }
    /* Own the coalesced application tail before Pause can reenter. */
    if (! reverseserverRetainPayload(t, reverse_line, buf) || ! reverseserverReconcileSource(t, reverse_line))
        return;
    if (reverse_state->phase != kReverseHalfWaiting)
        return;
    reverseserverMatchReverse(t, reverse_line);
}
