#include "FallbackReplay/fallback_replay.h"

#include "splice_buffer.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "wfrand.h"

static bool fallbackReplayBatchFits(fallback_replay_t *replay, buffer_pool_t *pool, size_t additional_bytes)
{
    const size_t pending_bytes = bufferqueueGetLength(&replay->pending);
    if (additional_bytes > replay->config->max_batch_bytes ||
        pending_bytes > replay->config->max_batch_bytes - additional_bytes)
        return false;

    const size_t total = pending_bytes + additional_bytes;
    if (total > UINT32_MAX)
        return false;

    buffer_pool_fit_t fit;
    return bufferpoolQueryBestFit(pool, total, bufferpoolGetLargeBufferPadding(pool), &fit);
}

static void fallbackReplayDiscardPending(fallback_replay_t *replay, buffer_pool_t *pool)
{
    while (bufferqueueGetEntryCount(&replay->pending) != 0)
        bufferpoolReuseBuffer(pool, bufferqueuePopFront(&replay->pending));
}

/* Retry only rejected retention, not each fragment. The node supplies the
 * budget; its other owners must still fit after replacing this FIFO. All
 * refusal checks precede mutation, and no callbacks run during replacement. */
static bool fallbackReplayTryCompact(fallback_replay_t *replay, buffer_pool_t *pool, buffer_budget_t *budget,
                                     sbuf_t **additional)
{
    if (! replay->config->compact_ordinary || replay->config->delay_ms == 0 ||
        (additional != NULL && sbufIsSplice(*additional)))
        return false;
    c_foreach(item, ww_sbuffer_queue_t, replay->pending.q)
    {
        if (sbufIsSplice(*item.ref))
            return false;
    }

    const size_t extra = additional != NULL ? sbufGetLength(*additional) : 0;
    assert(fallbackReplayBatchFits(replay, pool, extra));
    const uint32_t    total   = (uint32_t) (bufferqueueGetLength(&replay->pending) + extra);
    const uint16_t    padding = bufferpoolGetLargeBufferPadding(pool);
    buffer_pool_fit_t fit;
    if (! bufferpoolQueryBestFit(pool, total, padding, &fit))
        return false;

    buffer_budget_t available = {.limits = bufferbudgetGetLimits(budget), .used = bufferbudgetGetUsage(budget)};
    if (replay->pending.budget == budget)
        bufferbudgetRelease(
            &available,
            (buffer_budget_cost_t) {bufferqueueGetLength(&replay->pending), bufferqueueGetCharge(&replay->pending)});
    if (! bufferbudgetTryAcquire(&available, (buffer_budget_cost_t) {total, fit.allocation_charge}) ||
        ! bufferqueueReserveExtra(&replay->pending, 1))
        return false;

    sbuf_t *merged = bufferpoolGetBestFit(pool, total, padding);
    while (bufferqueueGetEntryCount(&replay->pending) != 0)
    {
        sbuf_t *part = bufferqueuePopFront(&replay->pending);
        merged       = sbufMoveRangeTo(pool, part, merged, sbufGetLength(part), total, padding);
        bufferpoolReuseBuffer(pool, part);
    }
    if (additional != NULL)
    {
        merged = sbufMoveRangeTo(pool, *additional, merged, sbufGetLength(*additional), total, padding);
        bufferpoolReuseBuffer(pool, *additional);
        *additional = NULL;
    }
    if (replay->pending.budget == NULL)
    {
        bufferqueueAttachBudget(&replay->pending, budget);
    }
    else
    {
        const bool rebound = bufferqueueTryRebindBudget(&replay->pending, budget);
        assert(rebound);
        discard rebound;
    }
    bufferqueuePushBack(&replay->pending, merged);
    return true;
}

/* Admission already proved complete merge geometry against fixed pool/config
 * bounds. Keep the empty queue bound for subsequent reentrant admission. */
static sbuf_t *fallbackReplayTakeBatch(fallback_replay_t *replay, buffer_pool_t *pool, size_t limit)
{
    if (bufferqueueGetEntryCount(&replay->pending) == 0)
        return NULL;
    assert(fallbackReplayBatchFits(replay, pool, 0));

    const uint32_t total   = (uint32_t) min(bufferqueueGetLength(&replay->pending), limit);
    const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
    if (bufferqueueGetEntryCount(&replay->pending) == 1 && sbufGetLength(bufferqueueFront(&replay->pending)) <= total &&
        sbufGetHeadroom(bufferqueueFront(&replay->pending)) >= padding)
    {
        return bufferqueuePopFront(&replay->pending);
    }

    bool has_splice = false;
    c_foreach(item, ww_sbuffer_queue_t, replay->pending.q) has_splice |= sbufIsSplice(*item.ref);
    sbuf_t *merged = has_splice ? bufferpoolGetSpliceBuffer(pool) : NULL;
    if (merged != NULL && sbufGetHeadroom(merged) < padding)
    {
        bufferpoolReuseBuffer(pool, merged);
        merged = NULL;
    }
    if (merged == NULL)
        merged = bufferpoolGetBestFit(pool, total, padding);

    while (bufferqueueGetEntryCount(&replay->pending) != 0)
    {
        sbuf_t *part = bufferqueuePopFront(&replay->pending);
        size_t  length = min(sbufGetLength(part), total - sbufGetLength(merged));
        merged         = sbufMoveRangeTo(pool, part, merged, length, total, padding);
        if (sbufGetLength(part) != 0)
        {
            bufferqueuePushFront(&replay->pending, part);
            break;
        }
        bufferpoolReuseBuffer(pool, part);
    }
    return merged;
}

static void fallbackReplayDeferred(void *userdata)
{
    fallback_replay_t *replay = userdata;
    /* Destroy cancels this embedded wake before the borrowed line state is cleared. */
    if (tunnelDispatchAdmitCallback(replay->deferred_line, replay->deferred_owner))
        discard lineCallWithRef(replay->deferred_line, replay->deferred_task, replay->deferred_owner);
}

static fallback_replay_result_e fallbackReplaySchedule(fallback_replay_t *replay, tunnel_t *owner, line_t *line,
                                                       LineTaskFnNoBuf task)
{
    if (replay->closing)
        return kFallbackReplayGone;
    if (replay->startup || replay->dispatching || replay->scheduled || replay->held ||
        bufferqueueGetEntryCount(&replay->pending) == 0)
        return kFallbackReplayOk;
    if (replay->config->delay_ms == 0 && replay->config->zero_delay_mode == kFallbackReplayCallerDriven)
        return kFallbackReplayOk;
    replay->deferred_line  = line;
    replay->deferred_owner = owner;
    replay->deferred_task  = task;
    if (replay->config->delay_ms == 0 && replay->config->zero_delay_mode == kFallbackReplayDeferred)
    {
        replay->scheduled =
            wloopDefer(getWorkerLoop(lineGetWID(line)), &replay->deferred, fallbackReplayDeferred, replay);
        return replay->scheduled ? kFallbackReplayOk : kFallbackReplayRefused;
    }

    const uint32_t delay_ms =
        replay->config->delay_ms == 0 ? 0 : fastRandJittered32(replay->config->delay_ms, replay->config->jitter_ms);
    replay->scheduled                      = true;
    const line_task_submit_result_e result = lineScheduleDelayedTask(line, task, delay_ms, owner, NULL);
    if (result == kLineTaskSubmitRejectedSettled)
    {
        replay->scheduled = false;
        return kFallbackReplayRefused;
    }
    assert((delay_ms == 0 && result == kLineTaskSubmitAcceptedAsync) ||
           (delay_ms != 0 && result == kLineTaskSubmitTimerArmed));
    return kFallbackReplayOk;
}

static fallback_replay_result_e fallbackReplayDispatch(fallback_replay_t *replay, tunnel_t *owner, line_t *line,
                                                       sbuf_t *payload, LineTaskFnNoBuf task)
{
    const bool was_dispatching = replay->dispatching;
    replay->dispatching        = true;
    /* The flow frame or task holds the line. An independent drain can
     * lose its slot even when other participants keep the line alive. */
    tunnelUpstreamPayload(replay->branch, line, payload);
    if (! lineCanStartWork(line, owner) || replay->branch == NULL)
        return kFallbackReplayGone;
    replay->dispatching = was_dispatching;
    return fallbackReplaySchedule(replay, owner, line, task);
}

fallback_replay_result_e fallbackReplayBegin(fallback_replay_t *replay, line_t *line, tunnel_t *branch,
                                             const fallback_replay_config_t *config, buffer_budget_t *budget,
                                             buffer_queue_t *transcript)
{
    assert(lineIsAlive(line) && lineIsOnCurrentWorker(line));
    assert(replay->branch == NULL && replay->config == NULL);
    assert(branch != NULL && config != NULL && budget != NULL && transcript != &replay->pending);
    assert(config->zero_delay_mode >= kFallbackReplayDeferred && config->zero_delay_mode <= kFallbackReplayImmediate);

    replay->pending = *transcript;
    bufferqueueInitEmpty(transcript);
    replay->config       = config;
    replay->branch       = branch;
    replay->initializing = true;
    replay->startup      = true;

    buffer_pool_t *pool = lineGetBufferPool(line);
    if (! fallbackReplayBatchFits(replay, pool, 0))
    {
        fallbackReplayDestroy(replay, pool);
        return kFallbackReplayRefused;
    }
    const bool attached = replay->pending.budget == NULL ? bufferqueueTryAttachBudget(&replay->pending, budget)
                                                         : bufferqueueTryRebindBudget(&replay->pending, budget);
    if (! attached && ! fallbackReplayTryCompact(replay, pool, budget, NULL))
    {
        fallbackReplayDestroy(replay, pool);
        return kFallbackReplayRefused;
    }
    address_context_t *destination = lineGetDestinationAddressContext(line);
    if (addresscontextClassifyTransport(destination) == kAddressContextTransportNone &&
        ! addresscontextDestinationIsPinned(destination))
    {
        addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
    }
    return kFallbackReplayOk;
}

void fallbackReplayMarkInitialized(fallback_replay_t *replay)
{
    assert(replay->branch != NULL && replay->initializing && replay->startup && ! replay->closing);
    replay->initializing = false;
}

fallback_replay_result_e fallbackReplayInitDone(fallback_replay_t *replay, tunnel_t *owner, line_t *line,
                                                LineTaskFnNoBuf task)
{
    assert(lineIsAlive(line) && lineIsOnCurrentWorker(line));
    assert(owner != NULL && task != NULL);
    if (replay->branch == NULL || replay->closing)
        return kFallbackReplayGone;
    assert(! replay->initializing && replay->startup);
    replay->startup = false;

    if (replay->config->delay_ms != 0)
        return fallbackReplaySchedule(replay, owner, line, task);

    sbuf_t *batch = fallbackReplayTakeBatch(replay, lineGetBufferPool(line), UINT32_MAX);
    if (batch == NULL)
        return kFallbackReplayOk;
    return fallbackReplayDispatch(replay, owner, line, batch, task);
}

fallback_replay_result_e fallbackReplaySubmit(fallback_replay_t *replay, tunnel_t *owner, line_t *line, sbuf_t *payload,
                                              LineTaskFnNoBuf task)
{
    assert(lineIsAlive(line) && lineIsOnCurrentWorker(line));
    assert(owner != NULL && task != NULL);
    if (replay->branch == NULL || replay->closing)
    {
        lineReuseBuffer(line, payload);
        return kFallbackReplayGone;
    }

    /* A queued upload can reach us after the previous send returned.
     * Only an active send or work still held here can delay it at zero delay. */
    if (replay->config->delay_ms == 0 && ! replay->startup &&
        (! replay->dispatching || replay->config->zero_delay_mode == kFallbackReplayImmediate) && ! replay->scheduled &&
        bufferqueueGetEntryCount(&replay->pending) == 0)
        return fallbackReplayDispatch(replay, owner, line, payload, task);

    if (! fallbackReplayBatchFits(replay, lineGetBufferPool(line), sbufGetLength(payload)) ||
        (! bufferqueueTryPushBack(&replay->pending, &payload) &&
         ! fallbackReplayTryCompact(replay, lineGetBufferPool(line), replay->pending.budget, &payload)))
    {
        lineReuseBuffer(line, payload);
        return kFallbackReplayRefused;
    }
    return fallbackReplaySchedule(replay, owner, line, task);
}

static void fallbackReplayWritable(void *userdata)
{
    /* The scoped decision already admitted and protects this slot. */
    fallback_replay_t *replay = userdata;
    replay->deferred_task(replay->deferred_owner, replay->deferred_line);
}

/* Freeze the due batch. Later input belongs to a later delay window and
 * stays with the dispatcher while this writer waits for the selected hop. */
static fallback_replay_result_e waitForBranch(fallback_replay_t *replay, tunnel_t *owner, line_t *line)
{
    if (! replay->held)
    {
        replay->held = true;
        tunnelBlockUpstreamPayload(owner, line);
        if (! replay->paused)
        {
            tunnelPrevDownstreamPause(owner, line);
            if (! lineCanStartWork(line, owner))
                return kFallbackReplayGone;
        }
    }
    if (! replay->paused &&
        ! tunnelDecide(
            owner, line, true, kTunnelDecisionWritable, false, &replay->writable, fallbackReplayWritable, replay))
        return kFallbackReplayRefused;
    return kFallbackReplayOk;
}

void fallbackReplayPressure(fallback_replay_t *replay, tunnel_t *owner, line_t *line, bool paused)
{
    replay->paused = paused;
    if (replay->held)
    {
        if (! paused && waitForBranch(replay, owner, line) == kFallbackReplayRefused)
            tunnelFailLine(owner, line);
        return;
    }
    if (paused)
        tunnelPrevDownstreamPause(owner, line);
    else
        tunnelPrevDownstreamResume(owner, line);
}

fallback_replay_result_e fallbackReplayOnTask(fallback_replay_t *replay, tunnel_t *owner, line_t *line,
                                              LineTaskFnNoBuf task)
{
    assert(lineIsAlive(line) && lineIsOnCurrentWorker(line));
    assert(owner != NULL && task != NULL);
    if (replay->branch == NULL || replay->closing)
        return kFallbackReplayGone;
    replay->scheduled = false;
    if (replay->startup || replay->dispatching)
        return kFallbackReplayOk;

    if (replay->paused || tunnelPressurePending(owner, line, true) || tunnelNeighborPayloadBlocked(owner, line, true))
        return waitForBranch(replay, owner, line);

    sbuf_t *batch = fallbackReplayTakeBatch(replay, lineGetBufferPool(line), kTunnelPayloadHandoffBytes);
    if (batch != NULL)
    {
        /* A split suffix is already due. Prevent a second delay timer. */
        const bool more                 = bufferqueueGetEntryCount(&replay->pending) != 0;
        replay->scheduled               = more;
        fallback_replay_result_e result = fallbackReplayDispatch(replay, owner, line, batch, task);
        if (result != kFallbackReplayOk)
            return result;
        if (more || replay->held)
            return waitForBranch(replay, owner, line);
    }
    else if (replay->held)
    {
        replay->held = false;
        tunnelUnblockUpstreamPayload(owner, line);
        tunnelPrevDownstreamResume(owner, line);
        if (! lineCanStartWork(line, owner))
            return kFallbackReplayGone;
    }
    return kFallbackReplayOk;
}

fallback_replay_result_e fallbackReplayDrainOne(fallback_replay_t *replay, tunnel_t *owner, line_t *line,
                                                LineTaskFnNoBuf task, bool *dispatched)
{
    assert(lineIsAlive(line) && lineIsOnCurrentWorker(line));
    assert(owner != NULL && task != NULL && dispatched != NULL);
    *dispatched = false;
    if (replay->branch == NULL || replay->closing)
        return kFallbackReplayGone;
    assert(replay->config->zero_delay_mode == kFallbackReplayCallerDriven);
    if (replay->startup || replay->dispatching)
        return kFallbackReplayOk;
    if (replay->config->delay_ms != 0)
        return fallbackReplaySchedule(replay, owner, line, task);

    sbuf_t *payload = bufferqueuePopFront(&replay->pending);
    if (payload == NULL)
        return kFallbackReplayOk;
    *dispatched = true;
    return fallbackReplayDispatch(replay, owner, line, payload, task);
}

void fallbackReplayCloseFromPrev(fallback_replay_t *replay, line_t *line)
{
    assert(lineIsAlive(line) && lineIsOnCurrentWorker(line));
    assert(replay->branch != NULL && ! replay->closing);
    replay->closing = true;
    if (! replay->initializing)
    {
        sbuf_t *batch = fallbackReplayTakeBatch(replay, lineGetBufferPool(line), UINT32_MAX);
        if (batch != NULL)
            tunnelUpstreamPayload(replay->branch, line, batch);
    }
}

void fallbackReplayDestroy(fallback_replay_t *replay, buffer_pool_t *pool)
{
    tunnelCancelFeedback(&replay->writable);
    if (wloopDeferPending(&replay->deferred))
        discard wloopDeferCancel(replay->deferred.loop, &replay->deferred);
    fallbackReplayDiscardPending(replay, pool);
    bufferqueueDestroy(&replay->pending);
    memoryZero(replay, sizeof(*replay));
}
