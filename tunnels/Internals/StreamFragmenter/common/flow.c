#include "loggers/network_logger.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_flow_advanced.h"
#include "structure.h"

static void continueDrain(void *userdata)
{
    streamfragmenter_lstate_t *ls = userdata;
    if (ls->protocol == kStreamFragmenterCollecting && ! streamfragmenterArmAssemblyTimer(ls->tunnel, ls->line))
    {
        tunnelFailLine(ls->tunnel, ls->line);
        return;
    }
    streamfragmenterDrain(ls->tunnel, ls->line);
}

static void runBurst(void *userdata)
{
    streamfragmenter_lstate_t *ls = userdata;
    tunnelRunDrain(&ls->wake_op, continueDrain, ls);
}

static void fragmentTimer(wtimer_t *timer)
{
    streamfragmenter_lstate_t *ls = weventGetUserdata(timer);
    assert(ls && ls->timer == timer && ls->timer_kind != kStreamFragmenterTimerNone);
    ls->timer      = NULL;
    ls->timer_kind = kStreamFragmenterTimerNone;
    tunnelRunDrain(&ls->timer_op, continueDrain, ls);
}

static bool armTimer(streamfragmenter_lstate_t *ls, streamfragmenter_timer_kind_t kind, uint64_t remaining)
{
    const uint32_t delay = (uint32_t) ((remaining + 999) / 1000);
    ls->timer            = wtimerAdd(getWorkerLoop(lineGetWID(ls->line)), fragmentTimer, delay, 1);
    if (! ls->timer)
        return false;
    ls->timer_kind = kind;
    weventSetUserData(ls->timer, ls);
    return tunnelRetainDrain(ls->tunnel, ls->line, &ls->timer_op);
}

void streamfragmenterCancelAssemblyTimer(streamfragmenter_lstate_t *ls)
{
    if (ls->timer_kind != kStreamFragmenterTimerAssembly)
        return;
    wtimerDeleteAndClear(&ls->timer);
    tunnelCancelDrain(&ls->timer_op);
    ls->timer_kind = kStreamFragmenterTimerNone;
}

void streamfragmenterCandidateFallback(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    assert(ls->protocol == kStreamFragmenterCollecting);
    streamfragmenterCancelAssemblyTimer(ls);
    ls->cuts     = 0;
    ls->protocol = kStreamFragmenterOpaque;
}

bool streamfragmenterArmAssemblyTimer(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    assert(ls->protocol == kStreamFragmenterCollecting);
    if (tunnelOutputSealed(t, l, true))
        return true;
    const uint64_t now = getHRTimeUs();
    if (now >= ls->assembly_deadline_us)
    {
        streamfragmenterCandidateFallback(t, l);
        return true;
    }
    return ls->timer_kind == kStreamFragmenterTimerAssembly ||
           armTimer(ls, kStreamFragmenterTimerAssembly, ls->assembly_deadline_us - now);
}

static uint64_t remainingDelay(streamfragmenter_lstate_t *ls, const streamfragmenter_tstate_t *ts)
{
    const uint64_t now = getHRTimeUs();
    if (! ls->delay_started)
    {
        while (ls->next_cut < ts->cut_count && ! (ls->cuts & (UINT64_C(1) << ls->next_cut)))
            ++ls->next_cut;
        const uint64_t delay = ls->next_cut < ts->cut_count ? (uint64_t) ts->cuts[ls->next_cut].delay_ms * 1000 : 0;
        ls->due_us           = now > UINT64_MAX - delay ? UINT64_MAX : now + delay;
        ls->delay_started    = true;
    }
    return now < ls->due_us ? ls->due_us - now : 0;
}

static sbuf_t *takeHelloSlice(streamfragmenter_lstate_t *ls, const streamfragmenter_tstate_t *ts,
                              stream_input_t *stream, uint32_t count)
{
    const streamfragmenter_boundary_t *previous = NULL;
    const streamfragmenter_boundary_t *next     = ls->next_cut < ts->cut_count ? &ls->boundaries[ls->next_cut] : NULL;
    for (uint8_t i = ls->next_cut; i > 0; --i)
    {
        if (ls->cuts & (UINT64_C(1) << (i - 1)))
        {
            previous = &ls->boundaries[i - 1];
            break;
        }
    }
    if ((! previous || ! previous->right) && (! next || ! next->right))
        return streamTakeBytes(stream, count);

    const uint8_t *wire = streamPeek(stream, count);
    if (! wire)
        return NULL;
    buffer_pool_t *pool   = lineGetBufferPool(ls->line);
    const uint32_t length = count + (previous && previous->right ? 5 : 0);
    sbuf_t        *output = bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
    streamfragmenterTlsSlice(output, wire, count, previous, next);
    streamConsume(stream, count);
    return output;
}

/* All queued bytes stay in WW. Only the active arrival has a schedule.
 * A large interval can span handoffs without advancing its cut twice. */
static sbuf_t *takeSlice(streamfragmenter_lstate_t *ls, const streamfragmenter_tstate_t *ts, input_t *input)
{
    const size_t size = inputLength(input);
    if (! size)
        return inputTake(input);
    const bool inspected = ts->tls_hello_fragment && ls->length != 0;
    if (! ls->length)
        ls->length = (uint32_t) size; /* Opaque input or an unmodified suffix. */

    uint32_t end = ls->length;
    if (ls->next_cut < ts->cut_count)
        end = ls->rewriting ? ls->boundaries[ls->next_cut].offset : ts->cuts[ls->next_cut].offset;
    assert(ls->consumed < end && end <= ls->length);
    const uint32_t  count  = min(end - ls->consumed, (uint32_t) kTunnelPayloadHandoffBytes);
    stream_input_t *stream = inputStream(input);
    /* A TLS probe can move pipe bytes into prepend space. Even an exact
     * final segment needs the onward-padding check on unchanged replay. */
    sbuf_t *output;
    if (ls->rewriting)
        output = takeHelloSlice(ls, ts, stream, count);
    else if (! inspected && count == size)
        output = inputTake(input);
    else
        output = streamTakeBytes(stream, count);
    if (! output)
        return NULL;
    ls->consumed += count;
    if (ls->consumed == end)
    {
        ls->delay_started = false;
        if (end < ls->length)
            ++ls->next_cut;
        else
        {
            ls->length = ls->consumed = ls->next_cut = 0;
            ls->rewriting                            = false;
            ls->cuts                                 = 0;
        }
    }
    return output;
}

static input_result_t writerWait(tunnel_t *t, line_t *l, tunnel_progress_t progress)
{
    if (progress == kTunnelFlowWaiting)
        return kInputBlocked;
    if (! tunnelOutputSealed(t, l, true))
        tunnelFailLine(t, l);
    return kInputReady;
}

input_result_t streamfragmenterWrite(tunnel_t *t, line_t *l, input_t *input)
{
    streamfragmenter_lstate_t       *ls = lineGetState(l, t);
    const streamfragmenter_tstate_t *ts = tunnelGetState(t);
    if (tunnelOutputSealed(t, l, true))
        return kInputReady;
    if (ls->waiting_for_est || ls->timer || wloopDeferPending(&ls->wake) || tunnelRetryPending(t, l, true))
        return kInputBlocked;

    const bool finishing = tunnelFinishIsDeferred(t, l);
    size_t     bytes     = 0;
    unsigned   entries   = 0;
    while (inputHasItem(input))
    {
        /* Empty arrivals before a TLS candidate have no cut or delay. */
        const uint64_t remaining = inputLength(input) ? remainingDelay(ls, ts) : 0;
        if (remaining)
        {
            if (! armTimer(ls, kStreamFragmenterTimerDelay, remaining))
            {
                LOGW("StreamFragmenter: timer admission refused");
                tunnelFailLine(t, l);
                return kInputReady;
            }
            return kInputBlocked;
        }
        const tunnel_progress_t progress = finishing ? tunnelWriteDrain(t, l, true) : tunnelWriteUpstream(t, l);
        if (progress != kTunnelFlowProceed)
            return writerWait(t, l, progress);
        if (bytes >= kTunnelPayloadHandoffBytes || entries == 64)
        {
            if (! tunnelRetainDrain(t, l, &ls->wake_op) ||
                ! wloopDefer(getWorkerLoop(lineGetWID(l)), &ls->wake, runBurst, ls))
            {
                tunnelFailLine(t, l);
                return kInputReady;
            }
            return kInputBlocked;
        }
        sbuf_t *output = takeSlice(ls, ts, input);
        if (! output)
            return kInputReady;
        bytes += sbufGetLength(output);
        ++entries;
        tunnelNextUpstreamPayload(t, l, output);
        if (! tunnelCanSend(t, l, true))
            return kInputReady;
    }

    /* A receiver can park the final piece without publishing pressure.
     * Finish already orders itself after this handoff. */
    if (! finishing)
    {
        const tunnel_progress_t progress = tunnelWriteUpstream(t, l);
        if (progress != kTunnelFlowProceed)
            return writerWait(t, l, progress);
    }
    return kInputReady;
}

void streamfragmenterDrain(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    if (ls->protocol == kStreamFragmenterCollecting || ls->waiting_for_est || tunnelOutputSealed(t, l, true))
        return;

    const bool finishing = tunnelFinishIsDeferred(t, l);
    if (! finishing && tunnelInputAwaitingResume(t, l, true))
    {
        tunnelResumeInput(t, l, true);
        return;
    }

    /* Assembly expiry or Est can make retained Ready input writable
     * outside a Payload turn. Keep a separate hold if this drain waits. */
    input_t *input = tunnelInput(t, l, true);
    if (! finishing && ! inputHasItem(input) && ! tunnelInputHeld(t, l, true))
    {
        streamfragmenterTryTransparent(t, l);
        return;
    }
    if (streamfragmenterWrite(t, l, input) == kInputBlocked)
    {
        if (! finishing)
            tunnelHoldUpstreamInput(t, l);
        return;
    }
    if (l->aborting || tunnelOutputSealed(t, l, true))
        return;
    if (finishing)
        tunnelCompleteFinish(t, l);
    else if (tunnelInputHeld(t, l, true))
        tunnelReleaseInputThen(t, l, true, streamfragmenterTryTransparent);
    else
        streamfragmenterTryTransparent(t, l);
}
