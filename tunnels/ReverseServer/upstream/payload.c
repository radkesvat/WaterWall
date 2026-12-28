#include "structure.h"
#include "tunnel_flow_advanced.h"

#include "loggers/network_logger.h"

void reverseserverTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    reverseserver_lstate_t *state = lineGetState(line, t);
    if (state->phase == kReverseHalfDraining || state->phase == kReverseHalfClosed || state->phase == kReverseHalfMoved)
    {
        lineReuseBuffer(line, buf);
        return;
    }
    if (state->phase == kReverseHalfPaired)
    {
        reverseserverForwardPairedPayload(t, line, buf);
        return;
    }

    if (state->user_line == line)
    {
        if (reverseserverRetainPayload(t, line, buf))
            reverseserverMatchUser(t, line);
        return;
    }
    reverseserver_tstate_t       *ts           = tunnelGetState(t);
    reverseserver_worker_state_t *worker_state = &ts->workers[lineGetWID(line)];
    sbuf_t                       *ordinary     = sbufTryEnsureOrdinary(lineGetBufferPool(line), buf);
    if (ordinary == NULL)
    {
        lineReuseBuffer(line, buf);
        reverseserverCloseLine(t, line);
        return;
    }
    buf = ordinary;
    const bool opening = state->phase == kReverseHalfOpening;
    if (opening)
    {
        const uint32_t count = min(sbufGetLength(buf), ts->handshake_length - state->handshake_read);
        /* Compare every fragment, but reveal no match result before the complete handshake arrives. */
        state->handshake_mismatch |=
            ! wCryptoEqual(sbufGetRawPtr(buf), ts->handshake_bytes + state->handshake_read, count);
        state->handshake_read += count;
        sbufShiftRight(buf, count);
        if (state->handshake_read != ts->handshake_length)
        {
            lineReuseBuffer(line, buf);
            return;
        }
        if (state->handshake_mismatch)
        {
            LOGD("ReverseServer: invalid reverse handshake");
            lineReuseBuffer(line, buf);
            reverseserverCloseLine(t, line);
            return;
        }
    }
    if (! reverseserverRetainPayload(t, line, buf))
        return;
    if (opening)
    {
        if (! pipeCanReply(t, line))
        {
            reverseserverCloseLine(t, line);
            return;
        }
        reverseserverEnterWaiting(&worker_state->reverse_links, state);
        tunnelHoldPressure(t, line, true);
    }
    assert(state->phase == kReverseHalfWaiting);
    reverseserverMatchReverse(t, line);
    if (opening && state->migrated)
    {
        // Keep this companion's claim while an earlier user close delays selection.
        if (state->phase == kReverseHalfWaiting && wloopDeferPending(&worker_state->retry_match))
            ++worker_state->deferred_transfers;
        else
            reverseserverCompleteTransfer(t, lineGetWID(line));
    }
}
