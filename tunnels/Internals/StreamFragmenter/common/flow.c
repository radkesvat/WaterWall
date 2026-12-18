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
    if (paused == ls->source_paused || (! paused && wloopDeferPending(&ls->wake)))
        return;
    ls->source_paused = paused;
    if (ls->next_paused)
        return;
    if (paused)
        tunnelPrevDownStreamPause(t, l);
    else
        tunnelPrevDownStreamResume(t, l);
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
        size_t charge;
        if (sbufTryGetQueueCharge(buf, &charge))
            streamfragmenterLogRetentionRefusal(ls, "queued output", sbufGetLength(buf), charge);
        else
            LOGW("StreamFragmenter: closing line: queued output allocation charge is unrepresentable "
                 "(incoming_bytes=%zu)",
                 sbufGetLength(buf));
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

static void drain(tunnel_t *t, line_t *l, bool independent)
{
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    /* A timer or wake can dispatch a new flow before its drain resumes. */
    if (ls->draining)
        return;
    if (wloopDeferPending(&ls->wake))
    {
        updatePressure(t, l);
        return;
    }
    ls->draining = true;
    const streamfragmenter_tstate_t *ts = tunnelGetState(t);
    for (;;)
    {
        /* Downstream pressure cannot interrupt the drain with reverse
         * input or Finish. Sample the assembly deadline after the call. */
        updatePressure(t, l);
        if (ls->protocol == kStreamFragmenterCollecting && getHRTimeUs() >= ls->assembly_deadline_us)
            streamfragmenterCandidateFallback(t, l);
        streamfragmenter_job_t *job = ls->head;
        if (job == NULL || ls->timer_kind == kStreamFragmenterTimerDelay || ls->waiting_for_est ||
            job->kind == kStreamFragmenterJobCandidate)
            break;
        while (job->next_cut < ts->cut_count && ! (job->cuts & (UINT64_C(1) << job->next_cut)))
            ++job->next_cut;
        const bool     cut = job->next_cut < ts->cut_count;
        const uint64_t now = getHRTimeUs();
        if (! job->delay_started)
        {
            const uint64_t delay = cut ? (uint64_t) ts->cuts[job->next_cut].delay_ms * 1000 : 0;
            job->due_us          = now > UINT64_MAX - delay ? UINT64_MAX : now + delay;
            job->delay_started   = true;
        }
        if (now < job->due_us)
        {
            const uint32_t delay = (uint32_t) ((job->due_us - now + 999) / 1000);
            ls->timer            = wtimerAdd(getWorkerLoop(lineGetWID(l)), fragmentTimer, delay, 1);
            if (ls->timer == NULL)
            {
                LOGW("StreamFragmenter: timer admission refused; closing line");
                streamfragmenterCloseLine(t, l);
                return;
            }
            ls->timer_kind = kStreamFragmenterTimerDelay;
            weventSetUserData(ls->timer, ls);
            break;
        }
        sbuf_t *output;
        if (cut)
        {
            const uint32_t offset = job->kind == kStreamFragmenterJobHello ? job->mapped_cuts[job->next_cut]
                                                                           : ts->cuts[job->next_cut].offset;
            const uint32_t length = offset - job->consumed;
            buffer_pool_t *pool    = lineGetBufferPool(l);
            const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
            // Every retained job already fits the 8 MiB byte budget; pool padding is aligned.
            output = sbufIsSplice(job->buf) ? bufferpoolGetSpliceBuffer(pool) : NULL;
            output = sbufMoveRangeTo(pool, job->buf, output, length, length, padding);
            job->consumed += length;
            ++job->next_cut;
            job->delay_started = false;
            const buffer_budget_cost_t cost = {
                .bytes  = sbufGetLength(job->buf),
                .charge = sbufGetQueueCharge(job->buf),
            };
            bufferbudgetReservationReduce(&job->reservation, cost);
        }
        else
        {
            output   = job->buf;
            ls->head = job->next;
            if (ls->head == NULL)
                ls->tail = NULL;
            bufferbudgetReservationRelease(&job->reservation);
            assert(ls->job_count != 0);
            --ls->job_count;
            memoryFree(job->mapped_cuts);
            memoryFree(job);
        }
        /* Publish the remainder before handing off this slice. Let queued
         * delivery and any feedback run before another delay or local Resume.
         * During an independent wake, same-direction input can still
         * exceed the job limit and retire this slot inline. */
        tunnelNextUpStreamPayload(t, l, output);
        if (independent && ! lineCanStartWork(l, t))
            return;
        if (tunnelDispatchHasFeedback(l) && (ls->head != NULL || ls->source_paused))
        {
            streamfragmenterYieldDrain(ls);
            return;
        }
    }
    ls->draining = false;
    streamfragmenterTryTransparent(t, l);
}
