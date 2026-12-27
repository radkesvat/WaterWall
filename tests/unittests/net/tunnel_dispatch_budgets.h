#pragma once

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

static void receiveGroup(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    discard t;
    lineReuseBuffer(line, buf);
}

enum
{
    kMiB = 1U << 20
};

static line_t *fillLine(void)
{
    line_t *line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    twfRequire(line->directions[0].budget == &line->default_budget &&
                   line->directions[1].budget == &line->default_budget && ! line->default_budget.used.charge &&
                   line->default_budget.limits.charge == 8 * kMiB && line->default_budget.limits.bytes == SIZE_MAX,
               "incorrect default or stale binding");
    tunnelBlockUpstreamPayload(path[kB], line);
    tunnelBlockUpstreamPayload(path[kC], line);
    tunnelBlockDownstreamPayload(path[kC], line);
    queueGroup(path[kA], line, true, kMiB, 1);
    queueGroup(path[kB], line, true, 5 * kMiB, 1);
    queueGroup(path[kD], line, false, 2 * kMiB, 0);
    twfRequire(lineQueuedCost(line, true).charge == 6 * kMiB && lineQueuedCost(line, false).charge == 2 * kMiB &&
                   lineQueuedCost(line, true).bytes == 2 && ! lineQueuedCost(line, false).bytes &&
                   lineQueuedPayloadCount(line, true) == 2 * recordsPerGroup() &&
                   lineQueuedPayloadCount(line, false) == recordsPerGroup() &&
                   line->default_budget.used.charge == 8 * kMiB && ! lineRunnableEventCount(line) &&
                   tunnelProducerShouldYield(line, true) && ! tunnelProducerShouldYield(line, false),
               "shared cost, pending payloads or yield counts incorrect");
    return line;
}

static void caseDirectionalLimits(twf_worker_env_t *env)
{
    const enum ram_profiles_e initial    = GSTATE.ram_profile;
    const enum ram_profiles_e profiles[] = {kRamProfileS1Memory,
                                            kRamProfileS2Memory,
                                            kRamProfileM1Memory,
                                            kRamProfileM2Memory,
                                            kRamProfileL1Memory,
                                            kRamProfileL2Memory};
    for (size_t i = 0; i < ARRAY_SIZE(profiles); ++i)
    {
        twfSetCase("one shared 8 MiB limit in every profile, including empty payloads and event metadata");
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
        twfRequire(checkedInput(path[up ? kB : kD], line, up, payload(line, 'x')) == kTunnelPayloadRefused &&
                       admission.settlements == 1 && ! admission.marker && ! admission.commits &&
                       ! tunnelPayloadPending(line, true) && ! tunnelPayloadPending(line, false) &&
                       ! line->default_budget.used.charge && ! line->default_budget.used.bytes,
                   "overflow left retained data or committed a refused grant");
        twfRequireEqualText(events.seq, "e", "overflow fabricated a graceful Finish");
        twfRequireEqualText(abort_order.seq, "BCDEA", "overflow failed to settle the participants");
        checkDeath(line);
        twfRequire(! wloopDeferPending(&env->worker.dispatch.wake), "spurious wake after overflow");
        tunnelNextUpstreamInit(path[kA], sibling);
        closeHere(path[kA], sibling);
        checkDeath(sibling);
    }
    GSTATE.ram_profile = initial;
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
                   line->default_budget.used.charge == 8 * kMiB && line->directions[1].owner == NULL &&
                   line->directions[1].ceiling == SIZE_MAX,
               "overfull destination mutated a binding");
    bufferbudgetReleaseCharge(&shared, 100 * kMiB);
    twfRequire(! lineTryRebindBudget(owner, line, true, &shared, 6 * kMiB - 1) && shared.used.charge == 408 * kMiB &&
                   lineTryRebindBudget(owner, line, true, &shared, 128 * kMiB) && shared.used.charge == 414 * kMiB &&
                   shared.used.bytes == 2 && line->default_budget.used.charge == 2 * kMiB &&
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
                   line->default_budget.used.charge == 2 * kMiB && lineQueuedCost(line, true).charge == 5 * kMiB &&
                   lineQueuedPayloadCount(line, true) == recordsPerGroup() && linePayloadParked(line, true),
               "refused restoration changed the binding, charges or parked input");
    twfRequire(lineTryRebindBudget(owner, line, true, NULL, SIZE_MAX) && shared.used.charge == 408 * kMiB &&
                   up->budget == &line->default_budget && up->ceiling == SIZE_MAX && ! up->owner && ! up->observer &&
                   line->default_budget.used.charge == 7 * kMiB && linePayloadParked(line, true) &&
                   linePayloadParked(line, false),
               "release or restoration lost a charge or gate");
    path[kC]->fnPayloadU = receiveGroup;
    tunnelUnblockUpstreamPayload(path[kC], line);
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    twfRequire(! lineQueuedCost(line, true).charge && lineTryRebindBudget(owner, line, true, NULL, 0) &&
                   up->budget == &line->default_budget && up->ceiling == 0 && ! up->owner &&
                   line->default_budget.used.charge == 2 * kMiB,
               "restoring an empty direction failed to retain its zero ceiling");
    twfRequire(lineTryRebindBudget(owner, line, true, &shared, 0) && up->budget == &shared && up->ceiling == 0 &&
                   ! tunnelProducerShouldYield(line, true),
               "empty transfer failed to install a zero ceiling");
    tunnelFailLine(owner, line);
    twfRequire(shared.used.charge == 408 * kMiB && ! line->default_budget.used.charge,
               "shutdown touched a sibling reservation");
    bufferbudgetReleaseCharge(&shared, 408 * kMiB);
    bufferbudgetAssertEmpty(&shared);
    checkDeath(line);
}

static void caseProducerWatermarks(twf_worker_env_t *env)
{
    twfSetCase("half a direction stops production, a quarter releases it once");
    events = abort_order = (twf_trace_t) {0};
    line_t *line         = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    tunnelBlockUpstreamPayload(path[kB], line);
    tunnelBlockUpstreamPayload(path[kC], line);
    tunnelBlockUpstreamPayload(path[kD], line);
    tunnelBlockDownstreamPayload(path[kC], line);
    queueGroup(path[kD], line, false, 2 * kMiB, 1);
    queueGroup(path[kC], line, true, 2 * kMiB, 0);
    queueGroup(path[kB], line, true, kMiB, 0);
    twfRequire(! tunnelProducerShouldYield(line, true), "opposite traffic spent the producer's allowance");
    queueGroup(path[kA], line, true, kMiB, 0);
    tunnel_feedback_wait_t wait = {0};
    char                   wake = 'w';
    twfRequire(tunnelProducerShouldYield(line, true) &&
                   tunnelDecide(path[kA], line, true, kTunnelDecisionProducer, false, &wait, recordDecision, &wake),
               "empty buffers were not charged at high water");
    path[kB]->fnPayloadU = receiveGroup;
    tunnelUnblockUpstreamPayload(path[kB], line);
    path[kB]->fnPayloadU = observeUp;
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(! events.len && ! tunnelProducerShouldYield(line, true) && tunnelFeedbackPending(&wait) &&
                   ! wloopDeferPending(&env->worker.dispatch.wake),
               "producer polled or woke above low water");
    twfRequire(! tunnelNeighborPayloadBlocked(path[kA], line, true),
               "an active decoder was denied input by a more distant gate");
    makeTransparent(path[kB], line);
    checkTransparent(path[kB], line);
    twfRequire(tunnelNeighborPayloadBlocked(path[kA], line, true), "a transparent relay hid the blocked receiver");
    path[kC]->fnPayloadU = receiveGroup;
    tunnelUnblockUpstreamPayload(path[kC], line);
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    twfRequire(! tunnelFeedbackPending(&wait) && ! tunnelNeighborPayloadBlocked(path[kA], line, true) &&
                   lineQueuedCost(line, true).charge == 2 * kMiB && linePayloadParked(line, false),
               "producer needed an empty queue or the other direction");
    twfRequireEqualText(events.seq, "w", "missing or repeated low-water wake");

    twfSetCase("a new directional ceiling can release or renew a producer hold");
    buffer_budget_t shared;
    bufferbudgetInit(&shared, (buffer_budget_cost_t) {SIZE_MAX, 16 * kMiB});
    twfRequire(lineTryRebindBudget(path[kA], line, true, &shared, 4 * kMiB) && tunnelProducerShouldYield(line, true) &&
                   tunnelDecide(path[kA], line, true, kTunnelDecisionProducer, false, &wait, recordDecision, &wake),
               "smaller ceiling did not impose pressure");
    wloopEnterOperation();
    twfRequire(lineTryRebindBudget(path[kA], line, true, &shared, 8 * kMiB) &&
                   lineTryRebindBudget(path[kA], line, true, &shared, 4 * kMiB),
               "could not change capacity");
    wloopLeaveOperation(env->loop);
    twfRequire(tunnelFeedbackPending(&wait) && events.len == 1, "producer ignored renewed pressure before entry");
    twfRequire(lineTryRebindBudget(path[kA], line, true, NULL, 2 * kMiB) && line->directions[1].ceiling == 2 * kMiB &&
                   tunnelProducerShouldYield(line, true),
               "restoring at exact charge failed or released pressure");
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(tunnelFeedbackPending(&wait) && events.len == 1, "exact-fit restoration woke the producer");
    twfRequire(lineTryRebindBudget(path[kA], line, true, NULL, SIZE_MAX) && events.len == 1,
               "raising the ceiling called the producer inside a budget transfer");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "ww", "capacity increase without dequeue lost its wake");
    twfRequire(! tunnelFeedbackPending(&wait) && linePayloadParked(line, true), "wake consumed the blocked output");
    bufferbudgetAssertEmpty(&shared);
    tunnelFailLine(path[kA], line);
    checkDeath(line);
}

static void caseLinkedProducer(twf_worker_env_t *env)
{
    twfSetCase("a reader follows only its destination's queued records and logical bytes");
    line_t *source = createLine(path[kA]);
    line_t *target = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], source);
    tunnelNextUpstreamInit(path[kA], target);
    tunnelBlockUpstreamPayload(path[kB], source);
    tunnelBlockUpstreamPayload(path[kB], target);
    tunnelBlockUpstreamPayload(path[kC], target);
    queueGroup(path[kA], source, true, 4 * kMiB, 1);
    queueGroup(path[kB], target, true, kMiB, 0);
    queueGroup(path[kA], target, true, kMiB, 0);
    const size_t           limit = 2 * recordsPerGroup();
    tunnel_feedback_wait_t wait  = {0};
    events = abort_order = (twf_trace_t) {0};
    char wake            = 'p';
    twfRequire(tunnelPayloadBatchShouldYield(target, true, limit) &&
                   ! tunnelPayloadBatchShouldYield(target, true, limit + 1) &&
                   tunnelContinueProducer(path[kA], source, target, true, limit, &wait, recordDecision, &wake) &&
                   tunnelContinueProducer(path[kA], source, target, true, limit, &wait, recordDecision, &wake) &&
                   ! tunnelContinueProducer(path[kA], source, target, true, limit + 1, &wait, recordDecision, &wake),
               "record limit failed to distinguish a coalesced wake from a conflicting request");
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(! events.len && ! wloopDeferPending(&env->worker.dispatch.wake), "polling a silent destination gate");
    tunnelDiscardInput(path[kB], target, true);
    twfRequireEqualText(events.seq, "p", "the source hold blocked its own reader");
    queueGroup(path[kA], target, true, 2 * kMiB, kMiB);
    twfRequire(! tunnelProducerShouldYield(target, true) && tunnelPayloadShouldYield(target, true) &&
                   tunnelContinueProducer(path[kA], source, target, true, limit + 1, &wait, recordDecision, &wake) &&
                   tunnelFeedbackPending(&wait),
               "coalesced reader ignored the logical byte limit");
    tunnelDiscardInput(path[kB], target, true);
    twfRequireEqualText(events.seq, "pp", "coalesced reader failed to resume with another record still parked");
    twfRequire(tunnelContinueProducer(path[kA], source, target, true, 1, &wait, recordDecision, &wake) &&
                   tunnelFeedbackPending(&wait),
               "could not park before owner retirement");
    tunnelFailLine(path[kA], source);
    twfRequire(! tunnelFeedbackPending(&wait), "a retired source kept its destination wake");
    tunnelFailLine(path[kA], target);
    twfRequireEqualText(events.seq, "pp", "canceled reader ran after owner retirement");
    checkDeath(target);
    checkDeath(source);

    twfSetCase("a surviving producer can observe loss of its destination");
    source = createLine(path[kA]);
    target = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], source);
    tunnelNextUpstreamInit(path[kA], target);
    tunnelBlockUpstreamPayload(path[kB], target);
    queueGroup(path[kA], target, true, kMiB, 0);
    twfRequire(tunnelContinueProducer(path[kA], source, target, true, 1, &wait, recordDecision, &wake) &&
                   tunnelFeedbackPending(&wait),
               "could not park before destination loss");
    tunnelFailLine(path[kA], target);
    twfRequire(! tunnelFeedbackPending(&wait) && lineCanStartWork(source, path[kA]) && ! lineIsAlive(target),
               "lost destination stranded its producer or closed the source");
    twfRequireEqualText(events.seq, "ppp", "surviving producer missed destination loss");
    closeHere(path[kA], source);
    checkDeath(target);
    checkDeath(source);
}
