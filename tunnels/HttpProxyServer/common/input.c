#include "internal.h"
#include "loggers/network_logger.h"

/* Shared bounded storage and HTTP framing for both Payload callbacks. */

void hpsClearDirection(hps_session_t *s, hps_direction_t d)
{
    hps_direction_state_t *dir = &s->directions[d];
    if (dir->output)
        lineReuseBuffer(s->line, dir->output);
    hpsClearHeader(s, d);
    *dir = (hps_direction_state_t) {0};
}

void hpsClearHeader(hps_session_t *s, hps_direction_t d)
{
    hps_trailer_owner_t *owner = s->directions[d].trailer;
    s->directions[d].trailer   = NULL;
    if (! owner)
        return;
    memoryZero(owner->storage, owner->length);
    memoryFree(owner->storage);
    memoryZero(owner, sizeof(*owner));
    memoryFree(owner);
}

void hpsRetainTrailer(hps_session_t *s, hps_direction_t d, const hps_header_t *header, char *storage, size_t length)
{
    assert(header->body.kind == kHpsBodyChunked && s->directions[d].trailer == NULL);
    hps_trailer_owner_t *owner = memoryAllocate(sizeof(*owner));
    *owner                   = (hps_trailer_owner_t) {.context = *header, .storage = storage, .length = length};
    s->directions[d].trailer   = owner;
}

/* The configured working window spans both parsers and both generated
 * headers. WW owns the rest of each delivery until the window advances. */
size_t hpsPendingBytes(hps_session_t *s)
{
    size_t n = 0;
    for (unsigned i = 0; i < 2; ++i)
    {
        const hps_direction_state_t *dir = &s->directions[i];
        n += dir->scanned;
        if (dir->output)
            n += sbufGetLength(dir->output);
    }
    return n;
}

static size_t window(hps_session_t *s, hps_direction_t d)
{
    return hpsSettings(s)->max_pending - hpsPendingBytes(s) + s->directions[d].scanned;
}

bool hpsQueueOutput(hps_session_t *s, hps_direction_t d, const char *data, size_t n)
{
    hps_direction_state_t *dir = &s->directions[d];
    assert(! dir->output);
    if (n > hpsSettings(s)->max_pending - hpsPendingBytes(s))
        return false;
    buffer_pool_t *pool = lineGetBufferPool(s->line);
    dir->output         = bufferpoolGetBestFit(pool, n, bufferpoolGetLargeBufferPadding(pool));
    sbufAppendBytesInPlace(dir->output, data, n);
    return true;
}

/* Return a mutable parser copy, preserving the original in WW through
 * route selection. A short header must not hold its own producer. */
int hpsReadHeader(hps_session_t *s, hps_direction_t d, char **block)
{
    hps_direction_state_t *dir = &s->directions[d];
    if (! tunnelInputHasItem(s->t, s->line, d == kHpsUpstream))
        return 0;
    if (! dir->header_at)
        dir->header_at = hpsNowMs(s);
    const size_t    max_header = hpsSettings(s)->max_header;
    const size_t    limit      = min(window(s, d), max_header);
    stream_input_t *stream     = inputStream(tunnelInput(s->t, s->line, d == kHpsUpstream));
    int             n          = hpStreamHeader(stream, &dir->scanned, limit, block);
    if (n == kHpStreamFailed)
    {
        s->phase = kHpsAbort;
        return 0;
    }
    if (n == -431 && limit < max_header)
        return -503;
    if (n < 0)
        LOGW("HttpProxyServer: refusing %s header (status=%d, max_header_bytes=%zu)",
             d == kHpsUpstream ? "request" : "response",
             -n,
             max_header);
    if (n)
        dir->header_at = 0;
    return n;
}

bool hpsRewriteHeaderOutput(hps_session_t *s, const hps_header_t *h, hps_direction_t d)
{
    size_t cap  = (size_t) hpsSettings(s)->max_header + 1024;
    char  *text = memoryAllocate(cap);
    size_t n = 0;
    bool   ok   = hpsRewriteHeader(h, d == kHpsDownstream, s->http10, text, cap, &n) && hpsQueueOutput(s, d, text, n);
    memoryFree(text);
    return ok;
}

hps_step_t hpsProcessBody(hps_session_t *s, hps_direction_t d)
{
    const bool             up  = d == kHpsUpstream;
    hps_direction_state_t *dir = &s->directions[d];
    if (dir->body.kind == kHpsBodyDone)
        return kHpsStepDone;
    if (! tunnelInputHasItem(s->t, s->line, up))
        return kHpsStepNeedInput;

    /* Stage the parser state separately until the write can proceed. In
     * particular, a split chunk line needs another read even under pressure. */
    stream_input_t *stream = inputStream(tunnelInput(s->t, s->line, up));
    hps_body_t      body   = dir->body;
    const size_t    room   = min(window(s, d), (size_t) kTunnelPayloadHandoffBytes);
    assert(body.kind != kHpsBodyChunked || dir->trailer != NULL);
    size_t used;
    bool      emit;
    const int result = hpStreamBodyStep(
        stream, room, &body, ! up && s->http10, dir->trailer ? &dir->trailer->context : NULL, &used, &emit);
    if (result == kHpStreamFailed)
    {
        s->phase = kHpsAbort;
        return kHpsStepBlocked;
    }
    if (result == kHpBodyInvalid || (! result && streamAvailable(stream) >= room))
    {
        hpsFail(s, result == kHpBodyInvalid ? (up ? 400 : 502) : 503);
        return kHpsStepProgress;
    }
    if (! result)
    {
        dir->scanned = streamAvailable(stream);
        return kHpsStepNeedInput;
    }

    dir->scanned = 0;
    if (emit && ! hpsCanWrite(s, d))
        return kHpsStepBlocked;
    sbuf_t *out = NULL;
    if (emit)
    {
        out = streamTakeBytes(stream, used);
        if (! out)
        {
            s->phase = kHpsAbort;
            return kHpsStepBlocked;
        }
    }
    else
        streamConsume(stream, used);
    dir->body = body;
    if (body.kind == kHpsBodyDone)
        hpsClearHeader(s, d);
    s->progress_at = hpsNowMs(s);
    if (out)
        hpsDeliverPayload(s, d, out);
    return kHpsStepProgress;
}

input_result_t hpsReceive(hps_session_t *s, hps_direction_t d, input_t *input)
{
    if ((d == kHpsUpstream && s->upload_stopped) || s->phase == kHpsError || s->phase == kHpsClosed ||
        s->phase == kHpsAbort || tunnelFinishIsDeferred(s->t, s->line))
    {
        while (inputHasItem(input))
            inputDrop(input);
        return kInputReady;
    }
    stream_input_t *stream  = inputStream(input);
    const sbuf_t   *arrival = streamArrival(stream);
    if (arrival && sbufGetLength(arrival))
        s->progress_at = hpsNowMs(s);
    streamDiscardEmpty(stream);
    return hpsRun(s, d);
}
