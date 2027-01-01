#include "internal.h"
#include "loggers/network_logger.h"

/* A complete header resets the scan, including after an informational response.
 * Only the body framing and any Connection nominations survive acceptance. */
static int responseHeader(const hpc_tstate_t *ts, hpc_lstate_t *ls, stream_input_t *stream)
{
    if (ls->header_scanned == 0)
        ls->header_at = ls->progress_at;

    hp_header_block_t *block;
    const int          length = hpStreamHeader(stream, &ls->header_scanned, ts->max_header, &block);
    if (length <= 0)
    {
        if (length == -414 || length == -431)
            LOGW("HttpProxyClient: response header exceeds protocol or configured limit (max_header_bytes=%u)",
                 ts->max_header);
        return length;
    }
    streamConsume(stream, (size_t) length);
    const hp_response_context_t context  = ts->connect                           ? kHpResponseToConnect
                                           : ! stringCompare(ts->method, "HEAD") ? kHpResponseToHead
                                                                                 : kHpResponseOrdinary;
    hps_header_t               *response = &block->parsed;
    int                         result   = length;
    if (hpParseResponse(block->text, (size_t) length, context, response))
        result = kHpBodyInvalid;
    else if (response->status < 200)
    {
        if (++ls->informational > kHpsInformationalLimit)
        {
            LOGW("HttpProxyClient: informational response limit exceeded");
            result = kHpBodyInvalid;
        }
    }
    else if (response->status >= 300)
    {
        LOGW("HttpProxyClient: closing connection: proxy rejected request (response_status=%u)", response->status);
        result = kHpBodyInvalid;
    }
    else
    {
        ls->body          = response->body;
        ls->trailer_names = hpCopyTrailerNames(response);
        ls->accepted      = true;
    }
    hpReleaseHeader(block, (size_t) length);
    return result;
}

static input_result_t readResponse(tunnel_t *t, line_t *l, input_t *input, bool draining)
{
    hpc_lstate_t       *ls      = lineGetState(l, t);
    const hpc_tstate_t *ts      = tunnelGetState(t);
    stream_input_t     *stream  = inputStream(input);
    const sbuf_t       *arrival = streamArrival(stream);
    if (arrival && sbufGetLength(arrival))
        ls->progress_at = hpcNow(l);
    streamDiscardEmpty(stream);
    const size_t initial = streamAvailable(stream);
    for (unsigned step = 0; streamAvailable(stream) != 0; ++step)
    {
        if (step == 64 || initial - streamAvailable(stream) >= kTunnelPayloadHandoffBytes)
            return hpcYield(t, l, false, draining);
        if (! ls->accepted)
        {
            const int length = responseHeader(ts, ls, stream);
            if (! length || length == kHpStreamFailed)
                return kInputReady;
            if (length < 0)
                goto invalid;
            if (! ls->accepted)
                continue;
            if (ts->connect)
            {
                tunnelRequireControlInput(t, l, false, false);
                tunnelStartupOpen(t, l, false);
            }
            else if (ls->body.kind == kHpsBodyDone)
                goto close;
            continue;
        }
        size_t     used;
        bool       emit;
        hps_body_t body = ls->body;
        if (ts->connect)
        {
            used = min(inputLength(input), (size_t) kTunnelPayloadHandoffBytes);
            emit = true;
        }
        else
        {
            int result =
                hpStreamBodyStep(stream, kTunnelPayloadHandoffBytes, &body, true, ls->trailer_names, &used, &emit);
            if (! result || result == kHpStreamFailed)
                return kInputReady;
            if (result < 0)
                goto invalid;
        }

        if (emit && (draining || inputIsRetry(input)))
        {
            const tunnel_progress_t progress = draining ? tunnelWriteDrain(t, l, false) : tunnelWriteDownstream(t, l);
            if (progress == kTunnelFlowWaiting)
                return kInputBlocked;
            if (progress == kTunnelFlowStopped)
                return kInputReady;
        }
        ls->body = body;
        if (! emit)
            streamConsume(stream, used);
        else if (! step && ! inputIsRetry(input) && used == initial && used == inputLength(input))
            inputForward(input); // A whole fresh body has unchanged headroom and representation.
        else
        {
            sbuf_t *piece = streamTakeBytes(stream, used);
            if (! piece)
                return kInputReady;
            tunnelPrevDownstreamPayload(t, l, piece);
        }
        if (! ts->connect && ls->body.kind == kHpsBodyDone)
            goto close;
    }
    return kInputReady;
invalid:
    if (hpcResponseBodyIncomplete(ls) || tunnelReceiverPayloadPending(t, l, true))
    {
        tunnelFailLine(t, l);
        return kInputReady;
    }
close:
    /* A complete response makes later uploads obsolete. Keep its writes
     * ahead of Finish even if the application has paused downloads. */
    if (! draining)
        tunnelCloseFrom(t, l);
    return kInputReady;
}

input_result_t httpproxyclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    if (tunnelFinishIsDeferred(t, l))
    {
        while (inputHasItem(input))
            inputDrop(input);
        return kInputReady;
    }
    return readResponse(t, l, input, false);
}

void hpcDrainResponse(tunnel_t *t, line_t *l)
{
    if (readResponse(t, l, tunnelInput(t, l, false), true) == kInputBlocked || l->aborting)
        return;
    hpcFinishResponse(t, l);
    if (! l->aborting)
        tunnelCompleteFinish(t, l);
}
