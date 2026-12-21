#include "loggers/network_logger.h"
#include "structure.h"

static void fragmentTimer(wtimer_t *timer);
static void drain(tunnel_t *t, line_t *l, bool independent);
static void continueDrain(void *userdata);

void streamfragmenterYieldDrain(streamfragmenter_lstate_t *ls)
{
    ls->draining = false;
    /* Quiescence can cancel the wake. Finish still owns the FIFO. */
    discard wloopDefer(getWorkerLoop(lineGetWID(ls->line)), &ls->wake, continueDrain, ls);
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

/* Only a change in combined pressure can call into the source. */
static void updatePressure(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t *ls    = lineGetState(l, t);
    const buffer_budget_cost_t usage = bufferbudgetGetUsage(&ls->budget);
    bool                       paused = ls->source_paused;
    if (usage.charge >= kStreamFragmenterHighCharge || ls->job_count >= kStreamFragmenterHighJobs)
        paused = true;
    else if (usage.charge <= kStreamFragmenterLowCharge && ls->job_count <= kStreamFragmenterLowJobs)
        paused = false;
    if (paused == ls->source_paused ||
        (! paused && (wloopDeferPending(&ls->wake) || tunnelFeedbackPending(&ls->handoff))))
        return;
    ls->source_paused = paused;
    if (ls->next_paused)
        return;
    if (paused)
        tunnelPrevDownstreamPause(t, l);
    else
        tunnelPrevDownstreamResume(t, l);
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
    if (ls->timer_kind == kStreamFragmenterTimerAssembly)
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
    return true;
}

static void runIndependentDrain(streamfragmenter_lstate_t *ls, bool assembly)
{
    line_t   *l = ls->line;
    tunnel_t *t = ls->tunnel;
    if (! lineCanStartWork(l, t))
        return;
    if (assembly)
    {
        /* An early timer rearms. At the deadline the candidate becomes
         * ordinary input and can drain with the rest of the queue. */
        if (! streamfragmenterArmAssemblyTimer(t, l))
        {
            LOGW("StreamFragmenter: assembly timer admission refused; closing line");
            streamfragmenterCloseLine(t, l);
            return;
        }
        if (ls->timer != NULL)
            return;
    }
    if (! tunnelDispatchCanStartBatch(l))
    {
        streamfragmenterYieldDrain(ls);
        return;
    }
    ls->settling_est = false;
    lineRef(l);
    drain(t, l, true);
    lineUnref(l);
}

static void continueDrain(void *userdata)
{
    runIndependentDrain(userdata, false);
}

static void fragmentTimer(wtimer_t *timer)
{
    streamfragmenter_lstate_t *ls = weventGetUserdata(timer);
    assert(ls != NULL && ls->timer == timer);
    const streamfragmenter_timer_kind_t kind = ls->timer_kind;
    assert(kind == kStreamFragmenterTimerAssembly || kind == kStreamFragmenterTimerDelay);
    ls->timer      = NULL; /* The event loop reclaims this one-shot after dispatch. */
    ls->timer_kind = kStreamFragmenterTimerNone;
    runIndependentDrain(ls, kind == kStreamFragmenterTimerAssembly);
}

void streamfragmenterDrain(tunnel_t *t, line_t *l)
{
    drain(t, l, false);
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

void streamfragmenterFlushReady(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t       *ls = lineGetState(l, t);
    const streamfragmenter_tstate_t *ts = tunnelGetState(t);
    if (ls->waiting_for_est || ls->settling_est || ls->next_paused || wloopIsQuiescing(getWorkerLoop(lineGetWID(l))))
        return;
    // Finish protects this slot. Submit only the already due prefix,
    // without arming another delay or waiting for a handshake.
    while (ls->head && ls->head->kind != kStreamFragmenterJobCandidate && ! remainingDelay(ls->head, ts))
    {
        sbuf_t *output = takeSlice(ls, ts);
        if (! tunnelNeighborPayloadFits(t, l, true, output))
        {
            lineReuseBuffer(l, output);
            break;
        }
        tunnelNextUpstreamPayload(t, l, output);
    }
}

static bool waitForOutput(streamfragmenter_lstate_t *ls)
{
    if (! tunnelNeighborPayloadBlocked(ls->tunnel, ls->line, true))
        return false;
    ls->draining       = false;
    const bool waiting = tunnelAfterNeighborGateClears(ls->tunnel, ls->line, true, &ls->handoff, continueDrain, ls);
    discard    waiting; // Quiescence leaves jobs with owner cleanup.
    return true;
}

static void drain(tunnel_t *t, line_t *l, bool independent)
{
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    if (ls->draining)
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
        if (ls->source_paused && ! ls->next_paused && waitForOutput(ls))
            return;
        updatePressure(t, l);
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
            if (! ls->timer)
            {
                LOGW("StreamFragmenter: timer admission refused; closing line");
                streamfragmenterCloseLine(t, l);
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
        if (bytes >= kTunnelPayloadHandoffBytes || entries == 64 || ! tunnelNeighborPayloadFits(t, l, true, job->buf))
        {
            streamfragmenterYieldDrain(ls);
            return;
        }

        // Publish the remainder before a handoff. An independent drain
        // can lose this slot to same-direction input during delivery.
        sbuf_t *output = takeSlice(ls, ts);
        bytes += sbufGetLength(output);
        ++entries;
        tunnelNextUpstreamPayload(t, l, output);
        if (independent && ! lineCanStartWork(l, t))
            return;
        if (tunnelDispatchHasRunnableEntries(l) && (ls->head || ls->source_paused))
        {
            streamfragmenterYieldDrain(ls);
            return;
        }
    }
    ls->draining = false;
    streamfragmenterTryTransparent(t, l);
}
