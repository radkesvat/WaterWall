#include "structure.h"
#include "tunnel_flow_advanced.h"

#include "loggers/network_logger.h"

input_result_t reverseserverTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    reverseserver_lstate_t *state = lineGetState(line, t);
    if (state->phase == kReverseHalfDraining || state->phase == kReverseHalfClosed || state->phase == kReverseHalfMoved)
    {
        inputDrop(input);
        return kInputReady;
    }
    if (state->phase == kReverseHalfPaired)
    {
        reverseserverForwardPairedPayload(t, line, inputTake(input));
        return kInputReady;
    }

    if (state->user_line == line)
    {
        if (reverseserverRetainPayload(t, line, inputTake(input)))
            reverseserverMatchUser(t, line);
        return kInputReady;
    }
    reverseserver_tstate_t       *ts           = tunnelGetState(t);
    reverseserver_worker_state_t *worker_state = &ts->workers[lineGetWID(line)];
    const bool opening = state->phase == kReverseHalfOpening;
    if (opening)
    {
        stream_input_t *stream = inputStream(input);
        streamDiscardEmpty(stream);
        const size_t count = min(streamAvailable(stream), ts->handshake_length - state->handshake_read);
        if (! count)
            return kInputReady;
        const uint8_t *fragment = streamPeek(stream, count);
        if (! fragment)
            return kInputReady;
        /* Compare every fragment with the same work, even after an earlier
         * mismatch. Reveal the result only at the full configured length. */
        state->handshake_mismatch |= ! wCryptoEqual(fragment, ts->handshake_bytes + state->handshake_read, count);
        state->handshake_read += (uint32_t) count;
        streamConsume(stream, count);
        if (state->handshake_read != ts->handshake_length)
            return kInputReady;
        if (state->handshake_mismatch)
        {
            LOGD("ReverseServer: invalid reverse handshake");
            reverseserverCloseLine(t, line);
            return kInputReady;
        }
    }
    // A validated spare can migrate before matching. Its application output
    // must travel with the handshake, independently of this slot's lifetime.
    while (inputHasItem(input))
        if (! reverseserverRetainPayload(t, line, inputTake(input)))
            return kInputReady;
    if (opening)
    {
        if (! pipeCanReply(t, line))
        {
            reverseserverCloseLine(t, line);
            return kInputReady;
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
    return kInputReady;
}
