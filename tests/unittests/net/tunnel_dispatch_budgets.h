#pragma once

#include "loggers/network_logger.h"
#include "tunnel_flow_advanced.h"

// A queued record owns the event, allocation capacity and padding, even when empty.
// Use a whole number of cache-line rounded allocations for each exact cost.
static unsigned recordsPerGroup(void)
{
    size_t   overhead = tunnelQueuedEventSize() + sizeof(sbuf_t) + kSbufAllocationAlignment;
    unsigned n        = 1;
    while ((n * overhead) % kCpuLineCacheSize)
        ++n;
    return n;
}

static void queueGroup(tunnel_t *sender, line_t *line, bool up, size_t charge, size_t bytes)
{
    const size_t count    = recordsPerGroup();
    const size_t overhead = tunnelQueuedEventSize() + sizeof(sbuf_t) + kSbufAllocationAlignment;
    const size_t before   = lineQueuedCost(line, up).charge;
    for (unsigned i = 0; i < count; ++i)
    {
        const size_t capacity = i ? kCpuLineCacheSize : charge - count * overhead - (count - 1) * kCpuLineCacheSize;
        sbuf_t      *body     = queuedAllocation(capacity, i ? 0 : bytes);
        twfRequire(tunnelSubmitPayload(sender, line, up, body, NULL, NULL) == kTunnelPayloadQueued,
                   "a fitting body was refused");
    }
    twfRequire(lineQueuedCost(line, up).charge == before + charge, "record group missed its target");
}

static input_result_t receiveGroup(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    lineReuseBuffer(line, buf);
    return kInputReady;
}

enum
{
    kMiB            = 1U << 20,
    kOppositeCharge = kLinePayloadLimit - 6 * kMiB,
    kProducerLow    = kLinePayloadLimit / 4
};

static_assert(kLineQueueLimit == 8 * kMiB && kLineControlReserve == (64U << 10) && kLinePayloadLimit == (8128U << 10),
              "normal lines reserve 64 KiB of their 8 MiB total for WW controls");
static_assert(kLinePayloadLimit / 2 == (4064U << 10) && kProducerLow == (2032U << 10),
              "default directional producer thresholds");

static line_t *fillLine(void)
{
    line_t *line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    twfRequire(line->directions[0].budget == &line->default_budget &&
                   line->directions[1].budget == &line->default_budget && ! line->default_budget.used.charge &&
                   line->default_budget.limits.charge == kLinePayloadLimit &&
                   line->default_budget.limits.bytes == SIZE_MAX,
               "incorrect default or stale binding");
    tunnelHoldUpstreamInput(path[kB], line);
    tunnelHoldUpstreamInput(path[kC], line);
    tunnelHoldDownstreamInput(path[kC], line);
    queueGroup(path[kA], line, true, kMiB, 1);
    queueGroup(path[kB], line, true, 5 * kMiB, 1);
    queueGroup(path[kD], line, false, kOppositeCharge, 0);
    twfRequire(lineQueuedCost(line, true).charge == 6 * kMiB && lineQueuedCost(line, false).charge == kOppositeCharge &&
                   lineQueuedCost(line, true).bytes == 2 && ! lineQueuedCost(line, false).bytes &&
                   lineQueuedPayloadCount(line, true) == 2 * recordsPerGroup() &&
                   lineQueuedPayloadCount(line, false) == recordsPerGroup() &&
                   line->default_budget.used.charge == kLinePayloadLimit && ! lineRunnableEventCount(line) &&
                   tunnelProducerShouldYield(line, true) && ! tunnelProducerShouldYield(line, false),
               "shared cost, pending payloads or yield counts incorrect");
    return line;
}

static void caseFullPayloadControls(twf_worker_env_t *env)
{
    twfSetCase("a full Payload budget can still queue repeated Est and ordered Finish");
    events = abort_order = (twf_trace_t) {0};
    line_t      *line    = fillLine();
    const size_t data    = line->backlog_count;
    wloopEnterOperation();
    // C already has blocked input from D, so the first control must queue.
    tunnelPrevDownstreamEst(path[kD], line);
    tunnelPrevDownstreamEst(path[kD], line);
    tunnelPrevDownstreamEst(path[kD], line);
    twfRequire(! line->aborting && lineRunnableEventCount(line) == 3 && line->backlog_count == data + 3 &&
                   line->default_budget.used.charge == kLinePayloadLimit && ! events.len,
               "queued controls spent data capacity or bypassed C's queue");
    wloopLeaveOperation(env->loop);
    twfRequireEqualText(events.seq, "eee", "repeated Est lost its place at data saturation");

    closeHere(path[kA], line);
    twfRequire(line->backlog_count == data + 1 && ! lineRunnableEventCount(line) &&
                   line->default_budget.used.charge == kLinePayloadLimit && ! line->aborting,
               "Finish did not park behind earlier full-budget data");
    path[kB]->fnPayloadU = receiveGroup;
    path[kC]->fnPayloadU = receiveGroup;
    tunnelReleaseUpstreamInput(path[kB], line);
    twfRequireEqualText(events.seq, "eeeB", "Finish jumped over C's input");
    tunnelReleaseUpstreamInput(path[kC], line);
    twfRequireEqualText(events.seq, "eeeBCDE", "Finish did not follow ordered delivery");
    twfRequire(! line->aborting && ! line->backlog_count && ! line->default_budget.used.charge,
               "a full-budget close leaked input or an event");
    checkDeath(line);
    path[kB]->fnPayloadU = observeUp;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static struct
{
    buffer_budget_t budget;
    unsigned        changes, releases;
    bool            overflow;
} controls;

static bool unexpectedPayloadUpdate(void *context, size_t charge, bool parked)
{
    discard context;
    discard charge;
    discard parked;
    twfRequire(false, "a pure control changed a Payload reservation");
    return false;
}

static void controlChanged(void *context)
{
    discard context;
    ++controls.changes;
}

static void controlReleased(void *context)
{
    discard context;
    ++controls.releases;
}

static void caseInlineInit(void)
{
    twfSetCase("inline Init notifies once per attached hop and forwarding leaves idle slots clear");
    const tunnel_budget_observer_t observer = {.changed = controlChanged};
    events                                  = (twf_trace_t) {0};
    memoryZero(&controls, sizeof(controls));
    bufferbudgetInit(&controls.budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    line_t *line = createLine(path[kA]);
    twfRequire(lineTryRebindBudget(path[kA], line, true, &controls.budget, 0), "failed to bind before Init");
    lineObserveBudget(path[kA], line, true, &observer);
    tunnelNextUpstreamInit(path[kA], line);
    twfRequireEqualU32(controls.changes, kCount - 1, "idle Init refreshed a receiver without waiting input");
    tunnelNextUpstreamPayload(path[kA], line, payload(line, 'x'));
    twfRequireEqualText(events.seq, "[x]", "the idle path did not forward inline");
    for (unsigned i = 0; i < kCount; ++i)
        checkDispatchClear(path[i], line);
    closeHere(path[kA], line);
    bufferbudgetAssertEmpty(&controls.budget);
    checkDeath(line);
}

static input_result_t fillControls(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(line, buf);
    const size_t count = kLineControlReserve / tunnelQueuedEventSize();
    for (size_t i = 0; i < count; ++i)
        tunnelPrevDownstreamEst(t, line);
    twfRequire(! line->aborting && line->backlog_count == count && lineRunnableEventCount(line) == count &&
                   ! lineQueuedCost(line, true).charge && ! lineQueuedCost(line, false).charge &&
                   ! line->default_budget.used.charge && ! controls.budget.used.charge && controls.changes,
               "the last fitting control was rejected, mischarged or invisible");
    twfRequire(lineTryRebindBudget(t, line, false, &controls.budget, SIZE_MAX) &&
                   lineTryRebindBudget(t, line, true, NULL, 0) && ! controls.budget.used.charge,
               "rebind tried to move control costs");
    // A pressure change must remain possible when no control record fits.
    tunnelHoldPressure(t, line, true);
    twfRequire(tunnelConsumerPaused(path[kA], line, true) && ! line->aborting && line->backlog_count == count,
               "a full control queue hid or refused a hold");
    tunnelReleaseUpstreamInput(t, line);
    twfRequire(! tunnelConsumerPaused(path[kA], line, true) && ! line->aborting && line->backlog_count == count,
               "a release consumed control space or waited behind a queued Est");
    if (controls.overflow)
    {
        tunnelPrevDownstreamEst(t, line);
        twfRequire(line->aborting && line->backlog_count == count && ! filler_count,
                   "rebind bought control space or the first excess record displaced an older control");
    }
    return kInputReady;
}

static void caseControlLimit(twf_worker_env_t *env)
{
    const size_t count = kLineControlReserve / tunnelQueuedEventSize();
    twfRequire(count >= kMaxChainLen + kTunnelDispatchQuantum, "control reserve is too small for one chain and turn");
    const tunnel_budget_observer_t observer = {
        .update = unexpectedPayloadUpdate, .changed = controlChanged, .release = controlReleased};
    path[kC]->fnPayloadU = fillControls;
    path[kB]->fnEstD     = countFiller;
    for (unsigned overflow = 0; overflow < 2; ++overflow)
    {
        twfSetCase("one shared control reserve survives zero data ceilings and rebind");
        events = abort_order = (twf_trace_t) {0};
        filler_count         = 0;
        memoryZero(&controls, sizeof(controls));
        controls.overflow = overflow != 0;
        bufferbudgetInit(&controls.budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
        line_t *line = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], line);
        twfRequire(lineTryRebindBudget(path[kC], line, true, &controls.budget, 0) &&
                       lineTryRebindBudget(path[kC], line, false, &controls.budget, 0),
                   "could not impose zero Payload ceilings");
        lineObserveBudget(path[kC], line, false, &observer);
        // The trigger enters inline. Each returning Est must queue until it leaves.
        tunnelNextUpstreamPayload(path[kB], line, payload(line, 't'));
        if (overflow)
        {
            twfRequire(! filler_count && line->aborting, "control overflow entered the receiver or skipped Abort");
            twfRequireEqualText(abort_order.seq, "BCDEA", "control overflow missed cleanup");
        }
        else
        {
            twfRequire(filler_count == kTunnelDispatchQuantum && twfLineRefCount(line) == 3,
                       "control-only backlog lost its turn or allocation hold");
            for (size_t i = kTunnelDispatchQuantum; i < count; i += kTunnelDispatchQuantum)
                discard wloopProcessEvents(env->loop, 0);
            twfRequire(filler_count == count && ! line->backlog_count && twfLineRefCount(line) == 2,
                       "control-only backlog dropped notifications or leaked its hold");
            closeHere(path[kA], line);
        }
        twfRequire(controls.releases == 1 && ! line->backlog_count && ! wloopDeferPending(&env->worker.dispatch.wake),
                   "control-only line leaked an observer, queue record or wake");
        bufferbudgetAssertEmpty(&controls.budget);
        checkDeath(line);
    }
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kB]->fnEstD     = tunnelDefaultDownstreamEst;
}

static unsigned capacity_warnings;

static void countCapacityWarning(int level, const char *message, int length)
{
    if (level != LOG_LEVEL_WARN || length <= 0)
        return;
    char warning[512];
    snprintf(warning, sizeof(warning), "%.*s", length, message);
    if (! strstr(warning, "cause=capacity"))
        return;
    const tunnel_dispatch_t *dispatch = &getCurrentWorker()->dispatch;
    twfRequire(! dispatch->active && ! dispatch->driving && ! queueHasEntries(&dispatch->aborts),
               "warning ran inside cancellation");
    ++capacity_warnings;
}

static void caseDirectionalLimits(twf_worker_env_t *env)
{
    logger_t *logger = createNetworkLogger(NULL, false);
    twfRequire(logger != NULL, "capacity warning fixture");
    loggerSetLevel(logger, LOG_LEVEL_WARN);
    loggerSetHandler(logger, countCapacityWarning);
    line_failure_bucket_t *capacity      = &env->worker.dispatch.failures[kLineFailureCapacity];
    *capacity                            = (line_failure_bucket_t) {0};
    const uint64_t            now        = env->loop->cur_hrtime;
    const enum ram_profiles_e initial    = GSTATE.ram_profile;
    const enum ram_profiles_e profiles[] = {kRamProfileS1Memory,
                                            kRamProfileS2Memory,
                                            kRamProfileM1Memory,
                                            kRamProfileM2Memory,
                                            kRamProfileL1Memory,
                                            kRamProfileL2Memory};
    for (size_t i = 0; i < ARRAY_SIZE(profiles); ++i)
    {
        twfSetCase("one shared 8,128 KiB Payload limit in every profile, including empty payloads and event metadata");
        GSTATE.ram_profile = profiles[i];
        events = abort_order = (twf_trace_t) {0};
        line_t *line         = fillLine();
        line_t *sibling      = createLine(path[kA]);
        twfRequire(! sibling->default_budget.used.charge && sibling->directions[0].budget != line->directions[0].budget,
                   "an unrelated line inherited the full budget");
        tunnelPrevDownstreamEst(path[kC], line);
        twfRequireEqualText(events.seq, "e", "data capacity blocked an inline control");
        admission     = (admission_trace_t) {0};
        const bool up = i % 2 == 0;
        // All but the last refusal share a window. No elapsed wall time is required.
        env->loop->cur_hrtime = now + (i + 1 == ARRAY_SIZE(profiles) ? 1000000 : 0);
        twfRequire(checkedInput(path[up ? kB : kD], line, up, payload(line, 'x')) == kTunnelPayloadRefused &&
                       admission.settlements == 1 && ! admission.marker && ! admission.commits &&
                       ! tunnelPayloadPending(line, true) && ! tunnelPayloadPending(line, false) &&
                       ! line->default_budget.used.charge && ! line->default_budget.used.bytes,
                   "overflow left retained data or committed a refused grant");
        twfRequireEqualText(events.seq, "e", "overflow fabricated a graceful Finish");
        twfRequireEqualText(abort_order.seq, "BCDEA", "overflow failed to settle the participants");
        twfRequire(line->failure.cause == kLineFailureCapacity && line->failure.abort_cause == kLineFailureCapacity &&
                       line->failure.direction == (up ? kLineFailureUpload : kLineFailureDownload) &&
                       line->failure.slot == path[kC]->chain_index && line->failure.queued_bytes == 2 &&
                       line->failure.retained_charge == kLinePayloadLimit && capacity->rate.total == i + 1 &&
                       capacity->aborts == i + 1 && capacity_warnings == (i + 1 == ARRAY_SIZE(profiles) ? 2U : 1U),
                   "overflow lost its source, pre-cancellation charges, rate limit or once-only count");
        checkDeath(line);
        twfRequire(! wloopDeferPending(&env->worker.dispatch.wake), "spurious wake after overflow");
        tunnelNextUpstreamInit(path[kA], sibling);
        closeHere(path[kA], sibling);
        checkDeath(sibling);
    }
    GSTATE.ram_profile = initial;
    networkloggerDestroy();
}

static void caseTransfers(void)
{
    twfSetCase("transfer exactly one direction, including parked records, with inclusive ceilings");
    line_t         *line = fillLine();
    buffer_budget_t shared;
    bufferbudgetInit(&shared, (buffer_budget_cost_t) {SIZE_MAX, 512 * kMiB});
    twfRequire(bufferbudgetTryAcquire(&shared, (buffer_budget_cost_t) {0, 508 * kMiB}),
               "could not reserve sibling share");
    tunnel_t *owner = path[kC];
    twfRequire(! lineTryRebindBudget(owner, line, true, &shared, 128 * kMiB) && shared.used.charge == 508 * kMiB &&
                   line->default_budget.used.charge == kLinePayloadLimit && line->directions[1].owner == NULL &&
                   line->directions[1].ceiling == SIZE_MAX,
               "overfull destination mutated a binding");
    bufferbudgetReleaseCharge(&shared, 100 * kMiB);
    twfRequire(! lineTryRebindBudget(owner, line, true, &shared, 6 * kMiB - 1) && shared.used.charge == 408 * kMiB &&
                   lineTryRebindBudget(owner, line, true, &shared, 128 * kMiB) && shared.used.charge == 414 * kMiB &&
                   shared.used.bytes == 2 && line->default_budget.used.charge == kOppositeCharge &&
                   ! lineTryRebindBudget(path[kB], line, true, NULL, SIZE_MAX),
               "ceiling or unrelated override corrupted transfer");
    twfRequire(bufferbudgetTryAcquire(&shared, (buffer_budget_cost_t) {0, 98 * kMiB}) &&
                   lineTryRebindBudget(owner, line, true, &shared, 128 * kMiB) &&
                   lineTryRebindBudget(owner, line, true, &shared, 6 * kMiB) &&
                   ! lineTryRebindBudget(owner, line, true, &shared, 6 * kMiB - 1) &&
                   line->directions[1].ceiling == 6 * kMiB && shared.used.charge == 512 * kMiB,
               "same-pointer transfer acquired a duplicate share or failed at equality");
    bufferbudgetReleaseCharge(&shared, 98 * kMiB);
    tunnelDiscardInput(path[kB], line, true);
    const tunnel_budget_observer_t observer = {0};
    const line_direction_t        *up       = &line->directions[1];
    lineObserveBudget(owner, line, true, &observer);
    twfRequire(! lineTryRebindBudget(owner, line, true, NULL, 0) &&
                   ! lineTryRebindBudget(owner, line, true, NULL, 5 * kMiB - 1),
               "restoration ignored the ceiling on 5 MiB of parked input");
    twfRequire(! line->aborting && up->budget == &shared && up->owner == owner && up->observer == &observer &&
                   up->ceiling == 6 * kMiB && shared.used.charge == 413 * kMiB && shared.used.bytes == 1 &&
                   line->default_budget.used.charge == kOppositeCharge &&
                   lineQueuedCost(line, true).charge == 5 * kMiB &&
                   lineQueuedPayloadCount(line, true) == recordsPerGroup() && linePayloadParked(line, true),
               "refused restoration changed the binding, charges or parked input");
    twfRequire(lineTryRebindBudget(owner, line, true, NULL, SIZE_MAX) && shared.used.charge == 408 * kMiB &&
                   up->budget == &line->default_budget && up->ceiling == SIZE_MAX && ! up->owner && ! up->observer &&
                   line->default_budget.used.charge == kLinePayloadLimit - kMiB && linePayloadParked(line, true) &&
                   linePayloadParked(line, false),
               "release or restoration lost a charge or gate");
    path[kC]->fnPayloadU = receiveGroup;
    tunnelReleaseUpstreamInput(path[kC], line);
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    twfRequire(! lineQueuedCost(line, true).charge && lineTryRebindBudget(owner, line, true, NULL, 0) &&
                   up->budget == &line->default_budget && up->ceiling == 0 && ! up->owner &&
                   line->default_budget.used.charge == kOppositeCharge,
               "restoring an empty direction failed to retain its zero ceiling");
    twfRequire(lineTryRebindBudget(owner, line, true, &shared, 0) && up->budget == &shared && up->ceiling == 0 &&
                   ! tunnelProducerShouldYield(line, true),
               "empty transfer failed to install a zero ceiling");
    admission = (admission_trace_t) {0};
    twfRequire(checkedInput(path[kA], line, true, queuedAllocation(0, 0)) == kTunnelPayloadRefused &&
                   ! admission.marker && ! admission.commits && admission.settlements == 1 && line->aborting,
               "a zero Payload ceiling borrowed control space for an empty buffer");
    twfRequire(shared.used.charge == 408 * kMiB && ! line->default_budget.used.charge,
               "shutdown touched a sibling reservation");
    bufferbudgetReleaseCharge(&shared, 408 * kMiB);
    bufferbudgetAssertEmpty(&shared);
    checkDeath(line);
}

static void observeCapacity(tunnel_t *t, line_t *line)
{
    twfRequire(tunnelNotified(t, line, true, kNotifyCapacity), "wake without destination capacity");
    twfRecord(&events, 'w');
}

static void caseProducerWatermarks(twf_worker_env_t *env)
{
    twfSetCase("half a direction stops production, a quarter releases it once");
    events = abort_order = (twf_trace_t) {0};
    line_t *line         = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    tunnelHoldUpstreamInput(path[kB], line);
    tunnelHoldUpstreamInput(path[kC], line);
    tunnelHoldUpstreamInput(path[kD], line);
    tunnelHoldDownstreamInput(path[kC], line);
    queueGroup(path[kD], line, false, 2 * kMiB, 1);
    queueGroup(path[kC], line, true, kProducerLow, 0);
    queueGroup(path[kB], line, true, kMiB, 0);
    twfRequire(! tunnelProducerShouldYield(line, true), "opposite traffic spent the producer's allowance");
    queueGroup(path[kA], line, true, kProducerLow - kMiB, 0);
    path[kA]->onProtocolProgress = observeCapacity;
    twfRequire(tunnelProducerShouldYield(line, true) && tunnelNotifyCapacity(path[kA], line, true, false, SIZE_MAX),
               "empty buffers were not charged at high water");
    path[kB]->fnPayloadU = receiveGroup;
    tunnelReleaseUpstreamInput(path[kB], line);
    path[kB]->fnPayloadU = observeUp;
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(! events.len && ! tunnelProducerShouldYield(line, true) &&
                   tunnelNotifyPending(path[kA], line, true, kNotifyCapacity) &&
                   ! wloopDeferPending(&env->worker.dispatch.wake),
               "producer polled or woke above low water");
    twfRequire(! tunnelNeighborPayloadBlocked(path[kA], line, true),
               "an active decoder was denied input by a more distant gate");
    makeTransparent(path[kB], line);
    checkTransparent(path[kB], line);
    twfRequire(tunnelNeighborPayloadBlocked(path[kA], line, true), "a transparent relay hid the blocked receiver");
    path[kC]->fnPayloadU = receiveGroup;
    tunnelReleaseUpstreamInput(path[kC], line);
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    twfRequire(! tunnelNotifyPending(path[kA], line, true, kNotifyCapacity) &&
                   ! tunnelNeighborPayloadBlocked(path[kA], line, true) &&
                   lineQueuedCost(line, true).charge == kProducerLow && linePayloadParked(line, false),
               "producer needed an empty queue or the other direction");
    twfRequireEqualText(events.seq, "w", "missing or repeated low-water wake");

    twfSetCase("a new directional ceiling can release or renew a producer hold");
    buffer_budget_t shared;
    bufferbudgetInit(&shared, (buffer_budget_cost_t) {SIZE_MAX, 16 * kMiB});
    twfRequire(lineTryRebindBudget(path[kA], line, true, &shared, 2 * kProducerLow) &&
                   tunnelProducerShouldYield(line, true) && tunnelNotifyCapacity(path[kA], line, true, false, SIZE_MAX),
               "smaller ceiling did not impose pressure");
    wloopEnterOperation();
    twfRequire(lineTryRebindBudget(path[kA], line, true, &shared, kLinePayloadLimit) &&
                   lineTryRebindBudget(path[kA], line, true, &shared, 2 * kProducerLow),
               "could not change capacity");
    wloopLeaveOperation(env->loop);
    twfRequire(tunnelNotifyPending(path[kA], line, true, kNotifyCapacity) && events.len == 1,
               "producer ignored renewed pressure before entry");
    twfRequire(lineTryRebindBudget(path[kA], line, true, NULL, kProducerLow) &&
                   line->directions[1].ceiling == kProducerLow && tunnelProducerShouldYield(line, true),
               "restoring at exact charge failed or released pressure");
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(tunnelNotifyPending(path[kA], line, true, kNotifyCapacity) && events.len == 1,
               "exact-fit restoration woke the producer");
    twfRequire(lineTryRebindBudget(path[kA], line, true, NULL, SIZE_MAX) && events.len == 1,
               "raising the ceiling called the producer inside a budget transfer");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "ww", "capacity increase without dequeue lost its wake");
    twfRequire(! tunnelNotifyPending(path[kA], line, true, kNotifyCapacity) && linePayloadParked(line, true),
               "wake consumed the blocked output");
    bufferbudgetAssertEmpty(&shared);
    tunnelFailLine(path[kA], line);
    checkDeath(line);
}

static line_t *capacity_source, *capacity_target;

static void observeDestination(tunnel_t *t, line_t *line)
{
    if (line == capacity_target)
    {
        twfRequire(tunnelNotified(t, line, true, kNotifyCapacity) && tunnelRequestTurn(t, capacity_source, true, false),
                   "could not resume the reader");
        return;
    }
    twfRequire(line == capacity_source && tunnelNotified(t, line, true, kNotifyTurn),
               "capacity notification reached the wrong reader");
    twfRecord(&events, 'p');
}

static void detachCapacityPair(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    if (capacity_target && line == capacity_source)
        tunnelCancelNotify(t, capacity_target, true, kNotifyCapacity);
    else if (capacity_source && capacity_target && line == capacity_target)
        twfRequire(tunnelRequestTurn(t, capacity_source, true, false), "could not report destination loss");
    if (line == capacity_source)
        capacity_source = NULL;
    capacity_target = NULL;
    cleanup(t, line, reason);
}

static void caseLinkedProducer(twf_worker_env_t *env)
{
    twfSetCase("a reader follows only its destination's queued records and logical bytes");
    line_t *source = createLine(path[kA]);
    line_t *target = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], source);
    tunnelNextUpstreamInit(path[kA], target);
    tunnelHoldUpstreamInput(path[kB], source);
    tunnelHoldUpstreamInput(path[kB], target);
    tunnelHoldUpstreamInput(path[kC], target);
    queueGroup(path[kA], source, true, 4 * kMiB, 1);
    queueGroup(path[kB], target, true, kMiB, 0);
    queueGroup(path[kA], target, true, kMiB, 0);
    const size_t           limit = 2 * recordsPerGroup();
    path[kA]->onProtocolProgress = observeDestination;
    path[kA]->onLineCleanup      = detachCapacityPair;
    capacity_source              = source;
    capacity_target              = target;
    events = abort_order = (twf_trace_t) {0};

    twfRequire(tunnelPayloadBatchShouldYield(target, true, limit) &&
                   ! tunnelPayloadBatchShouldYield(target, true, limit + 1) &&
                   tunnelNotifyCapacity(path[kA], target, true, false, limit) &&
                   tunnelNotifyCapacity(path[kA], target, true, false, limit) &&
                   tunnelNotifyPending(path[kA], target, true, kNotifyCapacity),
               "record limit failed to coalesce a repeated request");
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(! events.len && ! wloopDeferPending(&env->worker.dispatch.wake), "polling a silent destination gate");
    tunnelDiscardInput(path[kB], target, true);
    twfRequireEqualText(events.seq, "p", "the source hold blocked its own reader");
    queueGroup(path[kA], target, true, 2 * kMiB, kMiB);
    twfRequire(! tunnelProducerShouldYield(target, true) && tunnelPayloadShouldYield(target, true) &&
                   tunnelNotifyCapacity(path[kA], target, true, false, limit + 1) &&
                   tunnelNotifyPending(path[kA], target, true, kNotifyCapacity),
               "coalesced reader ignored the logical byte limit");
    tunnelDiscardInput(path[kB], target, true);
    twfRequireEqualText(events.seq, "pp", "coalesced reader failed to resume with another record still parked");
    twfRequire(tunnelNotifyCapacity(path[kA], target, true, false, 1) &&
                   tunnelNotifyPending(path[kA], target, true, kNotifyCapacity),
               "could not park before owner retirement");
    tunnelFailLine(path[kA], source);
    twfRequire(! tunnelNotifyPending(path[kA], target, true, kNotifyCapacity),
               "a retired source kept its destination wake");
    tunnelFailLine(path[kA], target);
    twfRequireEqualText(events.seq, "pp", "canceled reader ran after owner retirement");
    checkDeath(target);
    checkDeath(source);

    twfSetCase("a surviving producer can observe loss of its destination");
    source = createLine(path[kA]);
    target = createLine(path[kA]);
    capacity_source = source;
    capacity_target = target;
    tunnelNextUpstreamInit(path[kA], source);
    tunnelNextUpstreamInit(path[kA], target);
    tunnelHoldUpstreamInput(path[kB], target);
    queueGroup(path[kA], target, true, kMiB, 0);
    twfRequire(tunnelNotifyCapacity(path[kA], target, true, false, 1) &&
                   tunnelNotifyPending(path[kA], target, true, kNotifyCapacity),
               "could not park before destination loss");
    tunnelFailLine(path[kA], target);
    twfRequire(! tunnelNotifyPending(path[kA], target, true, kNotifyCapacity) && lineCanStartWork(source, path[kA]) &&
                   ! lineIsAlive(target),
               "lost destination stranded its producer or closed the source");
    twfRequireEqualText(events.seq, "ppp", "surviving producer missed destination loss");
    closeHere(path[kA], source);
    checkDeath(target);
    checkDeath(source);
    path[kA]->onLineCleanup      = cleanup;
    path[kA]->onProtocolProgress = NULL;
}
