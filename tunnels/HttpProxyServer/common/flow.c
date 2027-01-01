#include "internal.h"

/* Every turn belongs to the proxy slot. It can submit more work without
 * another proxy callback reentering its parser or changing its route. */
void hpsSchedulePump(hps_session_t *s)
{
    if (! tunnelRequestTurn(s->t, s->line, true, tunnelFinishIsDeferred(s->t, s->line)))
        tunnelFailLine(s->t, s->line);
}

enum
{
    kHpsWriteWait = kNotifyGateOpen | kNotifyPressure
};

static bool isHttpExchange(const hps_session_t *s)
{
    return s->phase == kHpsAwaitFinal || s->phase == kHpsResponse;
}

bool hpsCanWrite(hps_session_t *s, hps_direction_t d)
{
    hps_direction_state_t *dir          = &s->directions[d];
    const bool             up           = d == kHpsUpstream;
    const bool             final_upload = up && s->finishing_upload;
    if (tunnelNotifyPending(s->t, s->line, up, kHpsWriteWait))
        return false;
    /* A body or a raw suffix can require many handoffs. Wait for the
     * actual receiver. A generated control can enter behind a parked
     * payload, and a final upload crosses advisory pressure. */
    const bool data  = ! dir->output && (isHttpExchange(s) || s->phase == kHpsRelay || s->phase == kHpsFallback);
    const bool drain = tunnelFinishIsDeferred(s->t, s->line);
    if (data && ! final_upload)
    {
        const tunnel_progress_t progress = drain ? tunnelWriteDrain(s->t, s->line, up) : tunnelWrite(s->t, s->line, up);
        return progress == kTunnelFlowProceed;
    }
    const bool blocked = data && tunnelNeighborPayloadBlocked(s->t, s->line, up);
    if (! blocked && (final_upload || ! tunnelConsumerPaused(s->t, s->line, up)))
        return true;
    const bool waiting =
        final_upload ? tunnelNotifyGateOpen(s->t, s->line, up, drain) : tunnelNotifyPressure(s->t, s->line, up, drain);
    if (! waiting)
        tunnelFailLine(s->t, s->line);
    return false;
}

static void cancelDirection(hps_session_t *s, hps_direction_t d)
{
    tunnelCancelNotify(s->t, s->line, d == kHpsUpstream, kHpsWriteWait);
    tunnelCancelRetry(s->t, s->line, d == kHpsUpstream);
    hpsClearDirection(s, d);
}

/* Once this request ends, any following bytes belong to a second
 * exchange. Never parse them or forward them as part of this body. */
void hpsStopUpload(hps_session_t *s)
{
    /* Backend Finish can also arrive while a response is still draining. */
    if (s->phase == kHpsAwaitFinal)
    {
        hpClearTrailerNames(&s->trailer_names);
        s->body = (hps_body_t) {0};
    }
    s->upload_stopped = true;
    tunnelDiscardInput(s->t, s->line, true);
    cancelDirection(s, kHpsUpstream);
}

static bool relayOwesBytes(hps_session_t *s, hps_direction_t d)
{
    const hps_direction_state_t *dir = &s->directions[d];
    const bool                   up  = d == kHpsUpstream;
    return (tunnelInputHasItem(s->t, s->line, up) || dir->output || tunnelReceiverPayloadPending(s->t, s->line, up)) &&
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
    hpClearTrailerNames(&s->trailer_names);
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
    cancelDirection(s, kHpsDownstream);
    tunnelDiscardInput(s->t, s->line, false);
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

static size_t retained(hps_session_t *s, hps_direction_t d)
{
    const hps_direction_state_t *dir = &s->directions[d];
    return tunnelInputBytes(s->t, s->line, d == kHpsUpstream) + (dir->output ? sbufGetLength(dir->output) : 0);
}

static size_t backlog(hps_session_t *s, hps_direction_t d)
{
    if ((d == kHpsUpstream && s->upload_stopped) || (d == kHpsDownstream && s->finishing_upload))
        return 0;
    return retained(s, d) - s->directions[d].scanned;
}

/* Response storage can also pause uploads. Keep the session threshold
 * separate from a callback blocked on that direction's own handoff. */
static bool updatePressure(hps_session_t *s, hps_direction_t d, hps_direction_t incoming)
{
    const bool up = d == kHpsUpstream;
    if (! up && (s->phase == kHpsRequest || s->phase == kHpsError))
        return false;
    const size_t   own     = backlog(s, d);
    const uint64_t pending = own + (up ? (uint64_t) backlog(s, kHpsDownstream) : 0);
    const size_t limit = hpsSettings(s)->max_pending;
    if (pending >= limit * 3 / 4)
        tunnelHoldPressure(s->t, s->line, up);
    else if (pending <= limit / 2)
        tunnelReleaseInput(s->t, s->line, up);
    /* A protocol turn or the other direction can finish this operation.
     * Ask WW to reopen only the callback hold, through its normal retry. */
    if (! own && d != incoming && tunnelInputHeld(s->t, s->line, up))
        tunnelResumeInput(s->t, s->line, up);
    return own && d == incoming;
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
    if (d == kHpsDownstream && s->phase != kHpsAwaitFinal)
    {
        /* Submission commits the final reply even if WW queues it. */
        s->final_committed = true;
        tunnelSetOpenFailureRole(s->t, s->line, kOpenFailureStop);
    }
    hpsDeliverPayload(s, d, b);
    return true;
}

static bool relay(hps_session_t *s, hps_direction_t d)
{
    const bool up = d == kHpsUpstream;
    if ((up && s->upload_stopped) || (! up && s->finishing_upload))
        return false;
    if (s->directions[d].output)
        return flush(s, d);
    if (! tunnelInputHasItem(s->t, s->line, up) || ! hpsCanWrite(s, d))
        return false;
    input_t *input = tunnelInput(s->t, s->line, up);
    /* A delimiter peek can leave a resident prefix in a private pipe.
     * Restore onward padding if the relay now starts inside that prefix. */
    const size_t n     = min(inputLength(input), (size_t) kTunnelPayloadHandoffBytes);
    sbuf_t      *piece = streamTakeBytes(inputStream(input), n);
    if (! piece)
    {
        s->phase = kHpsAbort;
        return false;
    }
    hpsDeliverPayload(s, d, piece);
    return true;
}

static bool exchange(hps_session_t *s, hps_direction_t d)
{
    if (s->directions[d].output)
        return flush(s, d);
    if (d == kHpsDownstream && s->phase == kHpsAwaitFinal)
        return hpsProcessResponse(s);
    if (s->body.kind != kHpsBodyDone)
        return hpsProcessBody(s, d);
    if (d == kHpsUpstream)
        hpsStopUpload(s);
    else
        s->phase = kHpsClosed;
    return true;
}

static bool connectReply(hps_session_t *s)
{
    if (tunnelNotifyPending(s->t, s->line, false, kNotifyDeliveryOrParked))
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
        return hpsProcessRequest(s);
    case kHpsConnect:
        return connectReply(s);
    case kHpsFallback:
    case kHpsRelay:
        return relay(s, kHpsDownstream) || relay(s, kHpsUpstream);
    case kHpsAwaitFinal:
        return (! s->finishing_upload && exchange(s, kHpsDownstream)) ||
               (! s->upload_stopped && exchange(s, kHpsUpstream));
    case kHpsResponse:
        return exchange(s, kHpsDownstream);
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

static void hpsPump(hps_session_t *s)
{
    const uint64_t initial = (uint64_t) tunnelInputBytes(s->t, s->line, true) + tunnelInputBytes(s->t, s->line, false);
    for (unsigned i = 0; i < 64; ++i)
    {
        if (! step(s) || s->line->aborting)
            return;
        const uint64_t remaining =
            (uint64_t) tunnelInputBytes(s->t, s->line, true) + tunnelInputBytes(s->t, s->line, false);
        if (initial - remaining >= kTunnelPayloadHandoffBytes && remaining)
            break;
    }
    hpsSchedulePump(s);
}

static void finishPending(hps_session_t *s)
{
    if (tunnelNotifyPending(s->t, s->line, true, kNotifyTurn) ||
        tunnelNotifyPending(s->t, s->line, s->finishing_upload, kHpsWriteWait) ||
        tunnelRetryPending(s->t, s->line, s->finishing_upload))
        return;
    if (! s->finishing_upload && retained(s, kHpsDownstream) && ! hpsCanWrite(s, kHpsDownstream))
        return;
    if (isHttpExchange(s))
    {
        if (s->finishing_upload)
        {
            if (! s->upload_stopped)
                s->phase = kHpsAbort;
        }
        else if (s->phase == kHpsAwaitFinal || s->body.kind != kHpsBodyEof)
        {
            hpsFail(s, 502);
            hpsPump(s);
            return;
        }
    }
    if (s->phase != kHpsAbort)
        s->phase = kHpsClosed;
}

void hpsProgress(tunnel_t *t, line_t *l)
{
    discard hpsRun(lineGetState(l, t), kHpsNoDelivery);
}

input_result_t hpsRun(hps_session_t *s, hps_direction_t incoming)
{
    hpsPump(s);
    if (s->line->aborting)
        return kInputReady;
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
    {
        /* The surviving peer may need to supply credit to finish a write. */
        const bool up = ! s->finishing_upload;
        tunnelRequireControlInput(s->t, s->line, up, true);
        tunnelReleaseInput(s->t, s->line, up);
    }
    else
    {
        const bool upload   = updatePressure(s, kHpsUpstream, incoming);
        const bool download = updatePressure(s, kHpsDownstream, incoming);
        if (upload || download)
            return kInputBlocked;
    }
    return kInputReady;
}

void hpsFinish(hps_session_t *s, hps_direction_t d)
{
    const bool up = d == kHpsUpstream;
    if (s->phase == kHpsRequest)
    {
        if (tunnelInputHasItem(s->t, s->line, true))
            tunnelFailLine(s->t, s->line);
        return;
    }
    if ((up && (s->phase == kHpsError || s->upload_stopped)) || ! tunnelCanSend(s->t, s->line, up))
        return;
    if (up && s->phase == kHpsConnect)
        s->phase = kHpsRelay; /* The departed client no longer needs the 200. */
    if ((s->phase == kHpsRelay || s->phase == kHpsFallback) && ! retained(s, d))
        return;
    s->finishing_upload = up;
    if (up)
    {
        tunnelDiscardInput(s->t, s->line, false);
        cancelDirection(s, kHpsDownstream);
    }
    else
    {
        const line_failure_t failure = tunnelOpenFailure(s->t, s->line);
        if (failure != kLineFailureNone && tunnelStreamReaderGone(s->t, s->line, false))
            return;
        /* Keep a local error already waiting for client credit. hpsFail
         * also refuses to append a second final response. */
        if (s->phase == kHpsConnect || (isHttpExchange(s) && failure != kLineFailureNone))
            hpsFail(s, failure == kLineFailureConnectTimeout ? 504 : 502);
        else
            hpsStopUpload(s);
    }
    /* Finish already follows older inputs at this slot. Its remaining
     * work belongs to the delivered cursor and any generated header. */
    tunnelDeferFinish(s->t, s->line);
    discard hpsRun(s, kHpsNoDelivery);
}
