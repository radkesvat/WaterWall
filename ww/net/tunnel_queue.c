#include "tunnel_dispatch_internal.h"

static_assert(kLineControlReserve / sizeof(tunnel_dispatch_entry_t) >= kMaxChainLen + kTunnelDispatchQuantum,
              "WW control reserve must cover the longest chain plus one dispatch quantum");

line_slot_extra_t *ensureSlotExtra(line_t *line, tunnel_t *t)
{
    line_slot_extra_t **slot = slotExtraAddress(line, t);
    if (*slot == NULL)
    {
        *slot           = memoryAllocateZero(sizeof(**slot));
        (*slot)->target = t;
    }
    return *slot;
}

void releaseSlotExtra(line_t *line, tunnel_t *t)
{
    line_slot_extra_t **slot  = slotExtraAddress(line, t);
    line_slot_extra_t  *extra = *slot;
    if (extra == NULL)
        return;
    assert(! extra->input[0].delivered.first && ! extra->input[1].delivered.first && ! extra->input[0].pending &&
           ! extra->input[1].pending && ! queueHasEntries(&extra->pending) && ! queueHasEntries(&extra->controls) &&
           ! extra->candidate && ! extra->ready.next && ! queueHasEntries(&extra->drains) && ! extra->progress.next &&
           ! extra->transition && ! extra->action.next && ! inputHeld(&extra->input[0]) &&
           ! inputHeld(&extra->input[1]));
    *slot = NULL;
    memoryFree(extra);
}

bool lineTryRebindBudget(tunnel_t *self, line_t *line, bool upstream, buffer_budget_t *destination, size_t ceiling)
{
    if (! lineIsOnCurrentWorker(line) || line->is_packet_line || ! lineIsAlive(line) || line->creator == NULL ||
        self == NULL || self->chain != line->creator->chain)
        return false;
    line_direction_t *dir = &line->directions[upstream];
    if (dir->owner != NULL ? dir->owner != self : ! lineCanStartWork(line, self))
        return false;
    const bool restore = destination == NULL;
    if (restore)
        destination = &line->default_budget;
    if (dir->data.charge > ceiling)
        return false;
    if (destination != dir->budget)
    {
        if (! bufferbudgetTryAcquire(destination, dir->data))
            return false;
        bufferbudgetRelease(dir->budget, dir->data);
        dir->budget = destination;
    }
    dir->ceiling = ceiling;
    dir->owner   = restore ? NULL : self;
    if (restore)
        dir->observer = NULL;
    // A larger binding can release a producer without another dequeue.
    // Only schedule it here. The owner is still publishing the binding.
    dispatchUpdateProducerLimits(line, upstream);
    dispatchWakeProgress(line);
    return true;
}

void lineObserveBudget(tunnel_t *self, line_t *line, bool upstream, const tunnel_budget_observer_t *observer)
{
    discard dispatchWorker(line);
    assert(! line->is_packet_line && line->directions[upstream].owner == self);
    discard self;
    line->directions[upstream].observer = observer;
}

void dispatchReleaseBindings(line_t *line)
{
    assert(! line->backlog_count && ! queueHasEntries(&line->events));
    for (unsigned up = 0; up < 2; ++up)
    {
        line_direction_t *dir = &line->directions[up];
        assert(! dir->data.charge && ! dir->data.bytes && ! dir->drainable.charge && ! dir->drainable.bytes);
        assert(! dir->queued.charge && ! dir->queued.bytes && ! dir->payloads && ! dir->parked);
        const tunnel_budget_observer_t *observer = dir->observer;
        dir->budget                              = &line->default_budget;
        dir->owner                               = NULL;
        dir->observer                            = NULL;
        dir->ceiling                             = SIZE_MAX;
        if (observer != NULL && observer->release != NULL)
            observer->release(observer->context);
    }
    bufferbudgetAssertEmpty(&line->default_budget);
}

buffer_budget_cost_t lineInputCost(const line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    return line->directions[upstream].data;
}

buffer_budget_cost_t lineQueuedCost(const line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    return line->directions[upstream].queued;
}

size_t lineQueuedPayloadCount(const line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    return line->directions[upstream].payloads;
}

uint64_t linePayloadAttempts(const line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    return line->directions[upstream].attempts;
}

bool linePayloadParked(const line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    return line->directions[upstream].parked != 0;
}

bool tunnelPayloadPending(const line_t *line, bool upstream)
{
    return lineQueuedPayloadCount(line, upstream) != 0;
}

size_t tunnelReceiverPayloadCount(tunnel_t *self, line_t *line, bool upstream)
{
    discard               dispatchWorker(line);
    const tunnel_input_t *input = slotInput(line, self, upstream);
    return input ? input->payloads : 0;
}

bool tunnelReceiverPayloadPending(tunnel_t *self, line_t *line, bool upstream)
{
    return tunnelReceiverPayloadCount(self, line, upstream) != 0;
}

size_t tunnelQueuedEventSize(void)
{
    return sizeof(tunnel_dispatch_entry_t);
}

static bool observeCost(const line_direction_t *dir, size_t charge, bool parked)
{
    const tunnel_budget_observer_t *observer = dir->observer;
    return observer == NULL || observer->update == NULL || observer->update(observer->context, charge, parked);
}

/* No flow callbacks here. A binding can survive its protocol slot.
 * Its owner may schedule an independent, coalesced observation. */
void dispatchNotify(line_t *line, bool upstream)
{
    const tunnel_budget_observer_t *observer = line->directions[upstream].observer;
    if (observer != NULL && observer->changed != NULL && ! line->aborting)
        observer->changed(observer->context);
}

static bool acquireData(line_direction_t *dir, buffer_budget_cost_t cost, bool parked)
{
    assert(dir->data.charge <= dir->ceiling);
    if (cost.charge > dir->ceiling - dir->data.charge || ! bufferbudgetTryAcquire(dir->budget, cost))
        return false;
    if (! observeCost(dir, dir->data.charge + cost.charge, parked))
    {
        bufferbudgetRelease(dir->budget, cost);
        return false;
    }
    dir->data.charge += cost.charge;
    dir->data.bytes += cost.bytes;
    return true;
}

bool dispatchInputAcquire(line_t *line, bool up, buffer_budget_cost_t cost)
{
    line_direction_t *dir = &line->directions[up];
    return acquireData(dir, cost, dir->parked != 0);
}

void dispatchInputRelease(line_t *line, bool up, buffer_budget_cost_t cost)
{
    line_direction_t *dir = &line->directions[up];
    if (UNLIKELY(cost.charge > dir->data.charge || cost.bytes > dir->data.bytes))
    {
        LOGF("Input accounting underflow");
        abortProgramNow(1);
    }
    bufferbudgetRelease(dir->budget, cost);
    dir->data.charge -= cost.charge;
    dir->data.bytes -= cost.bytes;
    if (UNLIKELY(! observeCost(dir, dir->data.charge, dir->parked != 0)))
    {
        LOGF("A queue observer refused a release");
        abortProgramNow(1);
    }
}

/* Only at a stable queue boundary. A control owns exactly one record and
 * counts against the shared reserve regardless of Payload bindings. */
static size_t queuedControls(const line_t *line)
{
    assert(! line->is_packet_line && line->backlog_count >= line->directions[0].payloads &&
           line->backlog_count - line->directions[0].payloads >= line->directions[1].payloads);
    return line->backlog_count - line->directions[0].payloads - line->directions[1].payloads;
}

static bool reserveEvent(line_t *line, const tunnel_dispatch_entry_t *event, buffer_budget_cost_t *cost)
{
    if (! event->payload)
        return queuedControls(line) < kLineControlReserve / sizeof(*event);

    const bool        upstream = event->upstream;
    line_direction_t *dir      = &line->directions[upstream];
    if (! bufferbudgetTryGetCost(event->payload, cost))
        return false;
    if (cost->charge > SIZE_MAX - sizeof(*event))
        return false;
    cost->charge += sizeof(*event);
    const bool parked = dir->parked || event->capacity_wait || inputHeld(slotInput(line, event->start, upstream));
    if (! acquireData(dir, *cost, parked))
        return false;
    dir->queued.charge += cost->charge;
    dir->queued.bytes += cost->bytes;
    return true;
}

/* A transition waits for both directions. Once first in the mixed
 * queue it precedes every other choice here. Until then a later control
 * or reply can still release an older blocked input. */
static tunnel_dispatch_entry_t *receiverCandidate(const line_slot_extra_t *extra)
{
    if (extra->transition && extra->pending.next == &extra->transition->slot)
        return extra->transition;

    tunnel_dispatch_entry_t *first =
        queueHasEntries(&extra->controls) ? list_first_entry(&extra->controls, tunnel_dispatch_entry_t, channel) : NULL;
    for (unsigned up = 0; up < 2; ++up)
    {
        const tunnel_input_t *input = &extra->input[up];
        if (! input->runnable)
            continue;
        tunnel_dispatch_entry_t *head = list_first_entry(&input->queued, tunnel_dispatch_entry_t, channel);
        if (! first || head->sequence < first->sequence)
            first = head;
    }
    return first;
}

/* Only a change of candidate can move this receiver. Restoring its
 * original sequence visits at most the other ready slots on the line. */
static void refreshReceiver(line_t *line, line_slot_extra_t *extra)
{
    tunnel_dispatch_entry_t *first = receiverCandidate(extra);
    if (extra->candidate == first)
        return;

    // Inputs and ordinary controls count every runnable record. A
    // transition is runnable exactly while it is the candidate.
    if (extra->candidate && extra->candidate->transition)
        --line->runnable_event_count;
    if (first && first->transition)
        ++line->runnable_event_count;

    dispatchUnlink(&extra->ready);
    extra->candidate = first;
    if (! first)
        return;

    struct list_node *before = queueHead(&line->ready_receivers);
    struct list_node *node;
    list_for_each_prev(node, &line->ready_receivers)
    {
        if (list_entry(node, line_slot_extra_t, ready)->candidate->sequence < first->sequence)
            break;
        before = node;
    }
    list_add_tail(&extra->ready, before);
}

static void refreshInput(line_t *line, line_slot_extra_t *extra, bool upstream)
{
    tunnel_input_t   *input  = &extra->input[upstream];
    line_direction_t *dir    = &line->directions[upstream];
    const bool        held   = inputHeld(input);
    const size_t      parked = held ? input->payloads : 0;
    dir->parked              = dir->parked - input->parked + parked;
    input->parked            = parked;

    // A gate alone cannot delay Finish. A successor's Init can, even
    // when the final input has already moved to that successor.
    size_t runnable = 0;
    if (! freshSlot(line, extra->target))
    {
        if (input->payloads)
            runnable = held || (upstream && extra->hold_uploads) ? 0 : input->payloads;
        else if (input->finish && ! extra->init_held)
            runnable = 1;
    }
    line->runnable_event_count = line->runnable_event_count - input->runnable + runnable;
    input->runnable            = runnable;

    // Both neighbors may leave with eligible input still at this slot.
    // If replay blocks again, neither parked Finish can drive cleanup.
    if (extra->cancel_drain && ! extra->init_held && ! extra->cleaning && ! line->aborting && ! runnable &&
        ! extra->input[! upstream].runnable)
        dispatchScheduleAction(line, extra);
}

void dispatchUpdateInput(line_t *line, tunnel_t *t, bool upstream)
{
    line_slot_extra_t *extra  = slotExtra(line, t);
    line_direction_t  *dir    = &line->directions[upstream];
    const bool         parked = dir->parked != 0;
    refreshInput(line, extra, upstream);
    refreshReceiver(line, extra);
    if (parked != (dir->parked != 0) && ! observeCost(dir, dir->data.charge, dir->parked != 0))
        dispatchAbort(line);
    dispatchSchedule(getCurrentWorker(), line);
    dispatchNotify(line, upstream);
    dispatchWakeProgress(line);
}

/* Keep an empty gate visible to worker drain exactly once. A capacity
 * wait always has a queued record, so it needs no extra inventory entry. */
void dispatchSetInputGate(line_t *line, tunnel_t *t, bool upstream, uint8_t mask, bool block)
{
    tunnel_input_t *input    = &ensureSlotExtra(line, t)->input[upstream];
    const uint8_t   previous = input->gates;
    input->gates             = block ? previous | mask : previous & ~mask;
    if (previous == input->gates)
        return;

    if (! previous)
    {
        ++line->blocked_inputs;
        line_slot_extra_t *extra = slotExtra(line, t);
        if (upstream && extra->init_held)
            extra->hold_uploads = true;
    }
    else if (! input->gates)
    {
        assert(line->blocked_inputs);
        --line->blocked_inputs;
    }
    // A replay hold alone can allow completion on an empty input, so
    // update a pending release even if another gate remains closed.
    dispatchUpdateInput(line, t, upstream);
}

tunnel_dispatch_entry_t *dispatchFirstEvent(line_t *line)
{
    if (line->is_packet_line)
        return list_first_entry(&line->events, tunnel_dispatch_entry_t, order);
    assert(queueHasEntries(&line->ready_receivers));
    return list_first_entry(&line->ready_receivers, line_slot_extra_t, ready)->candidate;
}

static bool orderedInput(const tunnel_dispatch_entry_t *entry)
{
    return entry->kind == kTunnelFlowPayload || entry->kind == kTunnelFlowFinish;
}

static void linkReceiverEvent(line_slot_extra_t *extra, tunnel_dispatch_entry_t *entry)
{
    line_t         *line  = entry->line;
    const bool      up    = entry->upstream;
    tunnel_input_t *input = &extra->input[up];
    list_add_tail(&entry->slot, queueHead(&extra->pending));
    if (entry->transition)
    {
        assert(! extra->transition);
        extra->transition = entry;
    }
    else if (orderedInput(entry))
    {
        list_add_tail(&entry->channel, queueHead(&input->queued));
        if (entry->payload != NULL)
        {
            ++line->directions[up].payloads;
            ++input->payloads;
            if (entry->capacity_wait)
                input->capacity = true;
        }
        else
        {
            assert(! input->finish);
            input->finish = true;
        }
        refreshInput(line, extra, up);
    }
    else
    {
        list_add_tail(&entry->channel, queueHead(&extra->controls));
        ++line->runnable_event_count;
        if (entry->kind == kTunnelFlowInit)
            line->pending_init = entry->start;
    }
    refreshReceiver(line, extra);
}

static void unlinkReceiverEvent(line_slot_extra_t *extra, tunnel_dispatch_entry_t *entry)
{
    line_t         *line  = entry->line;
    const bool      up    = entry->upstream;
    tunnel_input_t *input = &extra->input[up];
    list_del(&entry->slot);
    if (entry->transition)
    {
        assert(extra->transition == entry);
        extra->transition = NULL;
    }
    else if (orderedInput(entry))
    {
        list_del(&entry->channel);
        if (entry->payload != NULL)
        {
            --line->directions[up].payloads;
            --input->payloads;
            if (entry->capacity_wait)
                input->capacity = false;
        }
        else
            input->finish = false;
        refreshInput(line, extra, up);
    }
    else
    {
        list_del(&entry->channel);
        --line->runnable_event_count;
        if (entry->kind == kTunnelFlowInit)
            line->pending_init = NULL;
    }
    refreshReceiver(line, extra);
}

tunnel_dispatch_entry_t *dispatchEnqueue(const tunnel_dispatch_entry_t *event)
{
    line_t              *line = event->line;
    buffer_budget_cost_t cost = {0};
    if (! line->is_packet_line && ! reserveEvent(line, event, &cost))
    {
        dispatchAbort(line);
        return NULL;
    }

    tunnel_dispatch_entry_t *entry = memoryAllocate(sizeof(*entry));
    *entry                         = *event;
    entry->cost                    = cost;
    if (line->backlog_count++ == 0)
    {
        lineRef(line);
        line->next_sequence = 0;
    }
    entry->sequence = ++line->next_sequence;
    list_add_tail(&entry->order, queueHead(&line->events));

    const bool         up    = entry->upstream;
    line_slot_extra_t *extra = ensureSlotExtra(line, entry->start);
    ++extra->input[up].pending;
    if (line->is_packet_line)
        ++line->runnable_event_count;
    else
        linkReceiverEvent(extra, entry);
    dispatchSchedule(getCurrentWorker(), line);
    // A producer can reach high water while parked on pressure alone.
    if (! line->is_packet_line && entry->payload)
        dispatchUpdateProducerLimits(line, up);
    dispatchNotify(line, up);
    return entry;
}

/* Transfer the buffer charge into the delivered view without reacquiring
 * it. Cancellation releases the whole event. The caller owns a logical
 * hold and settles the delivery grant separately. */
void dispatchUnlinkEvent(tunnel_dispatch_entry_t *entry, bool transfer)
{
    line_t            *line  = entry->line;
    const bool         up    = entry->upstream;
    tunnel_t          *t     = entry->start;
    line_slot_extra_t *extra = slotExtra(line, t);
    tunnel_input_t    *input = &extra->input[up];
    assert(input->pending && line->backlog_count && lineIsAlive(line));
    --input->pending;
    list_del(&entry->order);
    if (line->is_packet_line)
    {
        --line->runnable_event_count;
        if (! extra->progress.next && ! extra->input[0].pending && ! extra->input[1].pending)
            releaseSlotExtra(line, t);
    }
    else
    {
        unlinkReceiverEvent(extra, entry);
        if (entry->payload)
        {
            line_direction_t *dir = &line->directions[up];
            dir->queued.charge -= entry->cost.charge;
            dir->queued.bytes -= entry->cost.bytes;
            dispatchInputRelease(line, up, transfer ? (buffer_budget_cost_t) {.charge = sizeof(*entry)} : entry->cost);
        }
    }
    entry->release_line = --line->backlog_count == 0;
    dispatchSchedule(getCurrentWorker(), line);
    // Observe low water before a receiver can refill this direction.
    // Ready callbacks still recheck on entry after delivery or settlement.
    if (! line->is_packet_line && entry->payload)
        dispatchUpdateProducerLimits(line, up);
}
