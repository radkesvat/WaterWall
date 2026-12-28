#include "internal.h"

/* A chunk's prefix belongs to the first piece and its CRLF to the last.
 * The application delivery stays in WW across writer turns. */
static input_result_t uploadPiece(tunnel_t *t, line_t *l, input_t *input, bool draining)
{
    hpc_lstate_t       *ls        = lineGetState(l, t);
    const hpc_tstate_t *ts        = tunnelGetState(t);
    const bool          first     = ! draining && ! inputIsRetry(input);
    const bool          chunked   = ! ts->connect && ts->upload == kHpcBodyChunked;
    const size_t        remaining = inputLength(input);
    assert(! ts->connect || ls->accepted);
    if (! ts->connect &&
        (ts->upload == kHpcBodyNone || (ts->upload == kHpcBodyFixed && remaining > ls->upload_remaining)))
    {
        tunnelFailLine(t, l);
        return kInputReady;
    }
    if (! first)
    {
        tunnel_progress_t progress = draining ? tunnelWriteDrain(t, l, true) : tunnelWriteUpstream(t, l);
        if (progress == kTunnelFlowWaiting)
            return kInputBlocked;
        if (progress == kTunnelFlowStopped)
        {
            tunnelFailLine(t, l);
            return kInputReady;
        }
    }

    char   prefix[kHpcRequiredPaddingLeft + 1];
    size_t count = 0;
    if (chunked && first)
    {
        count = (size_t) stringNPrintf(prefix, sizeof(prefix), "%x\r\n", (unsigned) remaining);
        assert(count > 0 && count <= kHpcRequiredPaddingLeft);
    }

    const size_t n = min(remaining, (size_t) kTunnelPayloadHandoffBytes);
    /* A whole fresh chunk can reuse its wrapper even when earlier hops
     * spent some padding. Let WW reserve a replacement if the prefix won't fit. */
    stream_input_t *stream = inputStream(input);
    const bool      direct = n == remaining && (! count || sbufGetHeadroom(streamArrival(stream)) >= count);
    sbuf_t         *b      = direct ? inputTake(input) : streamTakeBytes(stream, n);
    if (! b)
        return kInputReady;
    if (count)
    {
        if (sbufGetHeadroom(b) < count || tunnelGetNode(t)->required_padding_left < count)
        {
            lineReuseBuffer(l, b);
            tunnelFailLine(t, l);
            return kInputReady;
        }
        memoryCopy(sbufShiftLeft(b, count), prefix, count);
    }
    if (! ts->connect && ts->upload == kHpcBodyFixed)
        ls->upload_remaining -= n;
    ls->progress_at = hpcNow(l);
    tunnelNextUpstreamPayload(t, l, b);
    if (n != remaining)
        return hpcYield(t, l, true, draining);
    if (chunked)
    {
        sbuf_t *suffix = hpcBuffer(l, 2);
        sbufAppendBytesInPlace(suffix, "\r\n", 2);
        tunnelNextUpstreamPayload(t, l, suffix);
    }
    return kInputReady;
}

input_result_t httpproxyclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    if (! hpcAllowed(t, l) || tunnelFinishIsDeferred(t, l) || inputLength(input) == 0)
    {
        inputDrop(input);
        return kInputReady;
    }
    return uploadPiece(t, l, input, false);
}

void hpcDrainUpload(tunnel_t *t, line_t *l)
{
    if (uploadPiece(t, l, tunnelInput(t, l, true), true) == kInputBlocked || l->aborting)
        return;
    hpcFinishUpload(t, l);
    if (! l->aborting)
        tunnelCompleteFinish(t, l);
}
