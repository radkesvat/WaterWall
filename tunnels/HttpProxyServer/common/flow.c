#include "internal.h"
#include "tunnel_pressure.h"
#include "tunnel_stream.h"

/* Every turn belongs to the proxy slot. It can submit more work without
 * another proxy callback reentering its parser or changing its route. */
void hpsSchedulePump(hps_session_t *s)
{
    if (! tunnelDecide(s->t,
                       s->line,
                       true,
                       kTunnelDecisionReady,
                       tunnelFinishIsDeferred(s->t, s->line),
                       &s->continuation,
                       hpsRun,
                       s))
        tunnelFailLine(s->t, s->line);
}

bool hpsCanWrite(hps_session_t *s, hps_direction_t d)
{
    hps_direction_state_t *dir          = &s->directions[d];
    const bool             up           = d == kHpsUpstream;
    const bool             final_upload = up && s->finishing_upload;
    if ((! final_upload && dir->paused) || tunnelFeedbackPending(&dir->writable))
        return false;
    /* A chunked body can generate many writes from one input. Stop at
     * the first blocked consumer, even when it opens silently. A wait on
     * the entire line would include the proxy's own parked input. */
    const bool body    = s->phase == kHpsExchange && ! dir->output;
    const bool blocked = body && tunnelNeighborPayloadBlocked(s->t, s->line, up);
    if (! blocked && (final_upload || ! tunnelPressurePending(s->t, s->line, up)))
        return true;
    const tunnel_decision_kind_t kind = blocked ? kTunnelDecisionWritable : kTunnelDecisionPressure;
    if (! tunnelDecide(s->t, s->line, up, kind, tunnelFinishIsDeferred(s->t, s->line), &dir->writable, hpsRun, s))
        tunnelFailLine(s->t, s->line);
    return false;
}

void hpsClearDirection(hps_session_t *s, hps_direction_t d)
{
    hps_direction_state_t *dir = &s->directions[d];
    hpsDiscardBuffer(s, &dir->input);
    hpsDiscardBuffer(s, &dir->output);
    hpsDiscardBuffer(s, &dir->deferred);
    hpsDiscardBuffer(s, &dir->incoming);
    hpsClearHeader(s, d);
    dir->header_at = 0;
}

/* Once this request ends, any following bytes belong to a second
 * exchange. Never parse them or forward them as part of this body. */
void hpsStopUpload(hps_session_t *s)
{
    s->upload_stopped = true;
    hpsClearDirection(s, kHpsUpstream);
}

static bool relayOwesBytes(hps_session_t *s, hps_direction_t d)
{
    const hps_direction_state_t *dir = &s->directions[d];
    const bool                   up  = d == kHpsUpstream;
    return (dir->input || dir->output || dir->deferred || tunnelReceiverPayloadPending(s->t, s->line, up)) &&
           ! tunnelStreamReaderGone(s->t, s->line, up);
}

void hpsFail(hps_session_t *s, unsigned status)
{
    if (s->phase == kHpsClosed || s->phase == kHpsAbort)
        return;
    if (s->phase == kHpsRelay || s->phase == kHpsFallback)
    {
        /* An idle timeout can race a held relay suffix. Earlier writes
         * already at the receiver still precede an ordinary close. */
        s->phase = status == 503 || relayOwesBytes(s, kHpsUpstream) || relayOwesBytes(s, kHpsDownstream) ? kHpsAbort
                                                                                                         : kHpsClosed;
        return;
    }
    if (s->finishing_upload || s->final_committed)
    {
        s->phase = kHpsAbort;
        return;
    }
    if (s->phase == kHpsError)
    {
        s->phase = kHpsClosed;
        return;
    }
    s->phase      = kHpsError;
    s->connect_at = 0;
    hpsStopUpload(s);
    hpsClearDirection(s, kHpsDownstream);
    const char *reason = "Bad Request";
    switch (status)
    {
    case 405:
        reason = "Method Not Allowed";
        break;
    case 407:
        reason = "Proxy Authentication Required";
        break;
    case 408:
        reason = "Request Timeout";
        break;
    case 414:
        reason = "URI Too Long";
        break;
    case 417:
        reason = "Expectation Failed";
        break;
    case 431:
        reason = "Request Header Fields Too Large";
        break;
    case 501:
        reason = "Not Implemented";
        break;
    case 502:
        reason = "Bad Gateway";
        break;
    case 503:
        reason = "Service Unavailable";
        break;
    case 504:
        reason = "Gateway Timeout";
        break;
    case 505:
        reason = "HTTP Version Not Supported";
        break;
    }
    char text[384];
    int  n = stringNPrintf(text,
                          sizeof(text),
                          "HTTP/1.%c %u %s\r\nContent-Length: 0\r\nConnection: close\r\n%s\r\n",
                          s->http10 ? '0' : '1',
                          status,
                          reason,
                          status == 407   ? "Proxy-Authenticate: Basic realm=\"WaterWall\"\r\n"
                           : status == 405 ? "Allow: GET, HEAD, POST, PUT, DELETE, OPTIONS, CONNECT\r\n"
                                           : "");
    if (! hpsQueueOutput(s, kHpsDownstream, text, (size_t) n))
        s->phase = kHpsClosed;
}

static size_t retained(const hps_direction_state_t *dir)
{
    return (dir->input ? sbufGetLength(dir->input) : 0) + (dir->output ? sbufGetLength(dir->output) : 0) +
           (dir->deferred ? sbufGetLength(dir->deferred) : 0);
}

static size_t backlog(const hps_direction_state_t *dir)
{
    /* A partial header needs the producer's next byte to make progress.
     * Its size limit and charge still apply. */
    return retained(dir) - (dir->header_at && dir->input ? sbufGetLength(dir->input) : 0);
}

static void updatePressure(hps_session_t *s, hps_direction_t d)
{
    const bool             up  = d == kHpsUpstream;
    hps_direction_state_t *dir = &s->directions[d];
    if (! up && (s->phase == kHpsRequest || s->phase == kHpsError))
        return; // A client Pause can arrive before route selection.
    size_t pending = backlog(dir);
    if (up)
        pending += backlog(&s->directions[kHpsDownstream]);
    const size_t limit = hpsSettings(s)->max_pending;
    /* During a drain only the opposite producer remains. It can need
     * reads for credit, even when the last write is still blocked. */
    const bool draining = tunnelFinishIsDeferred(s->t, s->line);
    const bool blocked  = dir->deferred != NULL;
    if (blocked != tunnelInputBlocked(s->t, s->line, up))
    {
        if (up)
            (blocked ? tunnelBlockUpstreamPayload : tunnelUnblockUpstreamPayload)(s->t, s->line);
        else
            (blocked ? tunnelBlockDownstreamPayload : tunnelUnblockDownstreamPayload)(s->t, s->line);
    }
    const bool pause =
        ! draining && (dir->paused || blocked || pending >= limit * 3 / 4 || (dir->read_paused && pending > limit / 2));
    if (dir->read_paused == pause || (! draining && ! pause && tunnelReceiverPayloadPending(s->t, s->line, up)))
        return;
    dir->read_paused = pause;
    if (up)
        tunnelPrevDownstreamPressure(s->t, s->line, pause);
    else
        tunnelNextUpstreamPressure(s->t, s->line, pause);
}

void hpsDeliverPayload(hps_session_t *s, hps_direction_t d, sbuf_t *b)
{
    s->progress_at = hpsNowMs(s);
    if (d == kHpsUpstream)
        tunnelNextUpstreamPayload(s->t, s->line, b);
    else
        tunnelPrevDownstreamPayload(s->t, s->line, b);
}

static bool flush(hps_session_t *s, hps_direction_t d)
{
    hps_direction_state_t *dir = &s->directions[d];
    if (! dir->output || ! hpsCanWrite(s, d))
        return false;
    sbuf_t *b   = dir->output;
    dir->output = NULL;
    if (d == kHpsDownstream && ! s->response_header)
        s->final_committed = true;
    hpsDeliverPayload(s, d, b);
    return true;
}

static bool admitDeferred(hps_session_t *s, hps_direction_t d)
{
    hps_direction_state_t *dir = &s->directions[d];
    if (! dir->deferred)
        return false;
    size_t room = hpsSettings(s)->max_pending - hpsPendingBytes(s);
    if ((d == kHpsUpstream ? s->phase == kHpsRequest : s->response_header) && room > 1024)
        room -= 1024;
    const size_t n = min(min((size_t) 16384, sbufGetLength(dir->deferred)), room);
    if (! n)
        return false;
    if (! hpsAppendInput(s, d, sbufGetRawPtr(dir->deferred), n))
        hpsFail(s, 503);
    else if (n == sbufGetLength(dir->deferred))
        hpsDiscardBuffer(s, &dir->deferred);
    else
        sbufShiftRight(dir->deferred, n);
    s->progress_at = hpsNowMs(s);
    return true;
}

static bool relay(hps_session_t *s, hps_direction_t d)
{
    hps_direction_state_t *dir = &s->directions[d];
    if (dir->output)
        return flush(s, d);
    sbuf_t **slot = dir->input ? &dir->input : &dir->deferred;
    if (! *slot || ! hpsCanWrite(s, d))
        return false;
    hpsDeliverPayload(s, d, tunnelTakeStreamPiece(s->line, slot));
    return true;
}

static bool exchange(hps_session_t *s, hps_direction_t d)
{
    hps_direction_state_t *dir = &s->directions[d];
    if (dir->output)
        return flush(s, d);
    if (d == kHpsDownstream && s->response_header)
        return hpsProcessResponse(s) || admitDeferred(s, d);
    if (d == kHpsUpstream && s->upload_stopped)
        return false;
    switch (hpsProcessBody(s, d))
    {
    case kHpsStepDone:
        if (d == kHpsUpstream)
            hpsStopUpload(s);
        else
            s->phase = kHpsClosed;
        return true;
    case kHpsStepNeedInput:
        return admitDeferred(s, d);
    case kHpsStepProgress:
        return true;
    case kHpsStepBlocked:
        return false;
    }
    assert(false);
    return false;
}

static bool connectReply(hps_session_t *s)
{
    if (tunnelFeedbackPending(&s->startup))
        return false;
    if (! tunnelCanSend(s->t, s->line, true))
    {
        hpsFail(s, 502);
        return true;
    }
    if (! hpsCanWrite(s, kHpsDownstream))
        return false;
    char success[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
    success[7]     = s->http10 ? '0' : '1';
    if (! hpsQueueOutput(s, kHpsDownstream, success, stringLength(success)))
        hpsFail(s, 503);
    else
    {
        s->phase = kHpsRelay;
        flush(s, kHpsDownstream);
    }
    return true;
}

static bool step(hps_session_t *s)
{
    switch (s->phase)
    {
    case kHpsRequest:
        return hpsProcessRequest(s) || admitDeferred(s, kHpsUpstream);
    case kHpsConnect:
        return connectReply(s);
    case kHpsFallback:
    case kHpsRelay:
        return relay(s, kHpsDownstream) || relay(s, kHpsUpstream);
    case kHpsExchange:
        return (! s->finishing_upload && exchange(s, kHpsDownstream)) || exchange(s, kHpsUpstream);
    case kHpsError:
        if (flush(s, kHpsDownstream))
            s->phase = kHpsClosed;
        return false;
    case kHpsClosed:
    case kHpsAbort:
        return false;
    }
    assert(false);
    return false;
}

void hpsPump(hps_session_t *s)
{
    for (unsigned i = 0; i < 64; ++i)
        if (! step(s))
            return;
    hpsSchedulePump(s);
}

static void finishPending(hps_session_t *s)
{
    hps_direction_t        d   = s->finishing_upload ? kHpsUpstream : kHpsDownstream;
    hps_direction_state_t *dir = &s->directions[d];
    if (tunnelFeedbackPending(&s->continuation) || tunnelFeedbackPending(&dir->writable))
        return;
    if (dir->paused && ! s->finishing_upload && retained(dir))
        return;
    if (s->phase == kHpsExchange)
    {
        if (s->finishing_upload)
        {
            if (! s->upload_stopped)
                s->phase = kHpsAbort;
        }
        else if (s->response_header || dir->body.kind != kHpsBodyEof)
        {
            hpsFail(s, 502);
            hpsPump(s);
            return;
        }
    }
    if (s->phase != kHpsAbort)
        s->phase = kHpsClosed;
}

void hpsRun(void *userdata)
{
    hps_session_t *s = userdata;
    if (hpsSettings(s)->workers[lineGetWID(s->line)].quiescing)
        return;
    hpsPump(s);
    const bool finishing = tunnelFinishIsDeferred(s->t, s->line);
    if (finishing && s->phase != kHpsClosed && s->phase != kHpsAbort)
        finishPending(s);
    if (s->phase == kHpsAbort)
        tunnelFailLine(s->t, s->line);
    else if (s->phase == kHpsClosed)
    {
        if (finishing)
            tunnelCompleteFinish(s->t, s->line);
        else
            tunnelCloseFrom(s->t, s->line);
    }
    else if (finishing)
        updatePressure(s, s->finishing_upload ? kHpsDownstream : kHpsUpstream);
    else
    {
        updatePressure(s, kHpsUpstream);
        updatePressure(s, kHpsDownstream);
    }
}

void hpsFinish(hps_session_t *s, hps_direction_t d)
{
    const bool up = d == kHpsUpstream;
    if (s->phase == kHpsRequest || (up && (s->phase == kHpsConnect || s->phase == kHpsError || s->upload_stopped)) ||
        ! tunnelCanSend(s->t, s->line, up))
        return;
    if ((s->phase == kHpsRelay || s->phase == kHpsFallback) && ! retained(&s->directions[d]))
        return;
    hpsDetachTimer(s);
    s->finishing_upload = up;
    if (up)
        hpsClearDirection(s, kHpsDownstream);
    else
    {
        hpsStopUpload(s);
        if (s->phase == kHpsConnect)
            hpsFail(s, 502);
    }
    /* Finish already follows older inputs at this slot. Its remaining
     * work is only the private prefix or suffix for the surviving side. */
    tunnelDeferFinish(s->t, s->line);
    hpsRun(s);
}
