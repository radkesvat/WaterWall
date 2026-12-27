#include "loggers/network_logger.h"
#include "net/tunnel_dispatch.h"
#include "structure.h"

static void fragmentTimer(wtimer_t *timer);

static void continueDrain(void *userdata);

static void runBurst(void *userdata)
{
    streamfragmenter_lstate_t *ls = userdata;
    tunnelRunDrain(&ls->wake_op, continueDrain, ls);
}

void streamfragmenterYieldDrain(streamfragmenter_lstate_t *ls)
{
    ls->draining = false;
    /* A withdrawn Pause cannot reopen the consumer's sealed edge. */
    if (wloopDeferPending(&ls->wake) || tunnelFeedbackPending(&ls->handoff) ||
        tunnelOutputSealed(ls->tunnel, ls->line, true))
        return;
    if (! tunnelRetainDrain(ls->tunnel, ls->line, &ls->wake_op) ||
        ! wloopDefer(getWorkerLoop(lineGetWID(ls->line)), &ls->wake, runBurst, ls))
        tunnelFailLine(ls->tunnel, ls->line);
}

void streamfragmenterLogRetentionRefusal(streamfragmenter_lstate_t *ls, const char *operation, size_t incoming_bytes,
                                         size_t incoming_charge)
{
    const buffer_budget_cost_t used = bufferbudgetGetUsage(&ls->budget);
    LOGW("StreamFragmenter: closing line: %s retention admission refused "
         "(retained_bytes=%zu, incoming_bytes=%zu, byte_limit=%u, retained_charge_bytes=%zu, "
         "incoming_charge_bytes=%zu, charge_limit_bytes=%u, queued_jobs=%u, job_limit=%u)",
         operation,
         used.bytes,
         incoming_bytes,
         (unsigned) kStreamFragmenterHardCharge,
         used.charge,
         incoming_charge,
         (unsigned) kStreamFragmenterHardCharge,
         (unsigned) ls->job_count,
         (unsigned) kStreamFragmenterHardJobs);
}

static void releaseSource(void *userdata)
{
    streamfragmenter_lstate_t *ls   = userdata;
    tunnel_t                  *t    = ls->tunnel;
    line_t                    *line = ls->line;
    if (tunnelInputBlocked(t, line, true) || tunnelFeedbackPending(&ls->handoff))
        return;
    ls->source_paused = false;
    if (! ls->next_paused)
        tunnelPrevDownstreamResume(t, line);
    streamfragmenterTryTransparent(t, line);
}

// The high watermark gates only this receiver. Keep one source hold
// across a low-watermark replay that reaches the high watermark again.
static void updatePressure(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t *ls    = lineGetState(l, t);
    const buffer_budget_cost_t usage = bufferbudgetGetUsage(&ls->budget);
    if (usage.charge >= kStreamFragmenterHighCharge || ls->job_count >= kStreamFragmenterHighJobs)
    {
        tunnelBlockUpstreamPayload(t, l);
        if (! ls->source_paused)
        {
            ls->source_paused = true;
            if (! ls->next_paused)
                tunnelPrevDownstreamPause(t, l);
        }
        return;
    }
    if (! ls->source_paused || usage.charge > kStreamFragmenterLowCharge || ls->job_count > kStreamFragmenterLowJobs ||
        tunnelFeedbackPending(&ls->handoff))
        return;
    tunnelUnblockUpstreamPayload(t, l);
    if (tunnelCanSend(t, l, false) &&
        ! tunnelDecide(t, l, true, kTunnelDecisionInputDrained, false, &ls->release, releaseSource, ls))
        tunnelFailLine(t, l);
}

bool streamfragmenterEnqueue(tunnel_t *t, line_t *l, sbuf_t *buf, uint64_t cuts, streamfragmenter_job_kind_t kind)
{
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    if (ls->job_count >= kStreamFragmenterHardJobs)
    {
        LOGW("StreamFragmenter: closing line: queued job limit reached "
             "(queued_jobs=%u, incoming_jobs=1, job_limit=%u, incoming_bytes=%zu)",
             (unsigned) ls->job_count,
             (unsigned) kStreamFragmenterHardJobs,
             sbufGetLength(buf));
        return false;
    }
    streamfragmenter_job_t *job = memoryAllocateZero(sizeof(*job));
    if (! bufferbudgetTryReserve(&ls->budget, buf, &job->reservation))
    {
        streamfragmenterLogRetentionRefusal(ls, "queued output", sbufGetLength(buf), sbufGetQueueCharge(buf));
        memoryFree(job);
        return false;
    }
    job->buf  = buf;
    job->cuts = cuts;
    job->kind = kind;
    if (ls->tail != NULL)
        ls->tail->next = job;
    else
        ls->head = job;
    ls->tail = job;
    ++ls->job_count;
    return true;
}

void streamfragmenterCancelAssemblyTimer(streamfragmenter_lstate_t *ls)
{
    if (ls->timer_kind != kStreamFragmenterTimerAssembly)
        return;
    assert(ls->timer != NULL);
    weventSetUserData(ls->timer, NULL);
    wtimerDelete(ls->timer);
    tunnelCancelDrain(&ls->timer_op);
    ls->timer      = NULL;
    ls->timer_kind = kStreamFragmenterTimerNone;
}

void streamfragmenterCandidateFallback(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    assert(ls->protocol == kStreamFragmenterCollecting && ls->candidate != NULL);
    streamfragmenterCancelAssemblyTimer(ls);
    ls->candidate->kind = kStreamFragmenterJobOrdinary;
    ls->candidate->cuts = 0;
    ls->candidate       = NULL;
    ls->protocol        = kStreamFragmenterOpaque;
}

bool streamfragmenterArmAssemblyTimer(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    assert(ls->protocol == kStreamFragmenterCollecting && ls->candidate != NULL);
    if (ls->timer_kind == kStreamFragmenterTimerAssembly || tunnelOutputSealed(t, l, true))
        return true;
    assert(ls->timer == NULL && ls->timer_kind == kStreamFragmenterTimerNone);
    const uint64_t now = getHRTimeUs();
    if (now >= ls->assembly_deadline_us)
    {
        streamfragmenterCandidateFallback(t, l);
        return true;
    }
    const uint64_t remaining = ls->assembly_deadline_us - now;
    const uint32_t delay     = (uint32_t) ((remaining + 999) / 1000);
    ls->timer                = wtimerAdd(getWorkerLoop(lineGetWID(l)), fragmentTimer, delay, 1);
    if (ls->timer == NULL)
        return false;
    ls->timer_kind = kStreamFragmenterTimerAssembly;
    weventSetUserData(ls->timer, ls);
    return tunnelRetainDrain(t, l, &ls->timer_op);
}

static void continueDrain(void *userdata)
{
    streamfragmenter_lstate_t *ls = userdata;
    if (ls->candidate && ! streamfragmenterArmAssemblyTimer(ls->tunnel, ls->line))
    {
        tunnelFailLine(ls->tunnel, ls->line);
        return;
    }
    streamfragmenterDrain(ls->tunnel, ls->line);
}

static void fragmentTimer(wtimer_t *timer)
{
    streamfragmenter_lstate_t *ls = weventGetUserdata(timer);
    assert(ls && ls->timer == timer && ls->timer_kind != kStreamFragmenterTimerNone);
    ls->timer      = NULL;
    ls->timer_kind = kStreamFragmenterTimerNone;
    tunnelRunDrain(&ls->timer_op, continueDrain, ls);
}

static uint64_t remainingDelay(streamfragmenter_job_t *job, const streamfragmenter_tstate_t *ts)
{
    const uint64_t now = getHRTimeUs();
    if (! job->delay_started)
    {
        while (job->next_cut < ts->cut_count && ! (job->cuts & (UINT64_C(1) << job->next_cut)))
            ++job->next_cut;
        const uint64_t delay = job->next_cut < ts->cut_count ? (uint64_t) ts->cuts[job->next_cut].delay_ms * 1000 : 0;
        job->due_us          = now > UINT64_MAX - delay ? UINT64_MAX : now + delay;
        job->delay_started   = true;
    }
    return now < job->due_us ? job->due_us - now : 0;
}

/* Splitting one large interval across handoffs does not add a cut or
 * restart its deadline. The final remainder can transfer directly. */
static sbuf_t *takeSlice(streamfragmenter_lstate_t *ls, const streamfragmenter_tstate_t *ts)
{
    streamfragmenter_job_t *job       = ls->head;
    const uint32_t          available = sbufGetLength(job->buf);
    uint32_t                interval  = available;
    if (job->next_cut < ts->cut_count)
    {
        const uint32_t offset =
            job->kind == kStreamFragmenterJobHello ? job->mapped_cuts[job->next_cut] : ts->cuts[job->next_cut].offset;
        interval = offset - job->consumed;
    }
    const uint32_t length = min(interval, (uint32_t) kTunnelPayloadHandoffBytes);
    if (length < available)
    {
        buffer_pool_t *pool   = lineGetBufferPool(ls->line);
        sbuf_t        *output = sbufIsSplice(job->buf) ? bufferpoolGetSpliceBuffer(pool) : NULL;
        output = sbufMoveRangeTo(pool, job->buf, output, length, length, bufferpoolGetLargeBufferPadding(pool));
        job->consumed += length;
        if (length == interval)
        {
            ++job->next_cut;
            job->delay_started = false;
        }
        bufferbudgetReservationReduce(&job->reservation, bufferbudgetGetCost(job->buf));
        return output;
    }
    sbuf_t *output = job->buf;
    ls->head       = job->next;
    if (! ls->head)
        ls->tail = NULL;
    bufferbudgetReservationRelease(&job->reservation);
    assert(ls->job_count);
    --ls->job_count;
    memoryFree(job->mapped_cuts);
    memoryFree(job);
    return output;
}

static bool waitForOutput(streamfragmenter_lstate_t *ls)
{
    tunnel_t *t = ls->tunnel;
    line_t   *l = ls->line;
    if (! tunnelNeighborPayloadBlocked(t, l, true) && ! tunnelPressurePending(t, l, true))
        return false;
    ls->draining = false;
    if (! tunnelDecide(t, l, true, kTunnelDecisionWritable, true, &ls->handoff, continueDrain, ls))
        tunnelFailLine(t, l);
    return true;
}

void streamfragmenterDrain(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    /* The consumer owns earlier handoffs through its own close. Leave
     * the private suffix for cleanup if no further handoff is possible. */
    if (ls->draining || tunnelOutputSealed(t, l, true))
        return;
    if (wloopDeferPending(&ls->wake) || tunnelFeedbackPending(&ls->handoff))
    {
        updatePressure(t, l);
        return;
    }
    ls->draining = true;
    const streamfragmenter_tstate_t *ts = tunnelGetState(t);
    size_t                           bytes   = 0;
    unsigned                         entries = 0;
    for (;;)
    {
        if (ls->source_paused && ! ls->next_paused && tunnelCanSend(t, l, false) && waitForOutput(ls))
            return;
        updatePressure(t, l);
        if (l->aborting)
            return;
        if (ls->protocol == kStreamFragmenterCollecting && getHRTimeUs() >= ls->assembly_deadline_us)
            streamfragmenterCandidateFallback(t, l);
        streamfragmenter_job_t *job = ls->head;
        if (! job || ls->timer_kind == kStreamFragmenterTimerDelay || ls->waiting_for_est ||
            job->kind == kStreamFragmenterJobCandidate)
            break;
        const uint64_t remaining = remainingDelay(job, ts);
        if (remaining)
        {
            const uint32_t delay = (uint32_t) ((remaining + 999) / 1000);
            ls->timer            = wtimerAdd(getWorkerLoop(lineGetWID(l)), fragmentTimer, delay, 1);
            if (! ls->timer || ! tunnelRetainDrain(t, l, &ls->timer_op))
            {
                LOGW("StreamFragmenter: timer admission refused; closing line");
                tunnelFailLine(t, l);
                return;
            }
            ls->timer_kind = kStreamFragmenterTimerDelay;
            weventSetUserData(ls->timer, ls);
            break;
        }
        if (ls->next_paused)
            break;
        if (waitForOutput(ls))
            return;
        if (bytes >= kTunnelPayloadHandoffBytes || entries == 64)
        {
            streamfragmenterYieldDrain(ls);
            return;
        }

        // The flow, timer or writer decision protects this slot.
        // Publish the remainder before transferring the next slice.
        sbuf_t *output = takeSlice(ls, ts);
        bytes += sbufGetLength(output);
        ++entries;
        tunnelNextUpstreamPayload(t, l, output);
        if (! tunnelCanSend(t, l, true))
            return; // Abort or the consumer's close owns outstanding jobs.
    }
    ls->draining = false;
    streamfragmenterTryTransparent(t, l);
}
