#include "tunnel_dispatch_internal.h"

static_assert(kLineControlReserve / sizeof(tunnel_dispatch_entry_t) >= kMaxChainLen + kTunnelDispatchQuantum,
              "WW control reserve must cover the longest chain plus one dispatch quantum");

void resetDispatchSlot(line_dispatch_slot_t *slot)
{
    assert(! slot->input[0].delivered.first && ! slot->input[1].delivered.first && ! slot->input[0].pending &&
           ! slot->input[1].pending && ! queueHasEntries(&slot->pending) && ! queueHasEntries(&slot->controls) &&
           ! slot->candidate && ! slot->ready.next && ! queueHasEntries(&slot->drains) &&
           ! queueHasEntries(&slot->wakes) && ! slot->progress.next && ! slot->transition && ! slot->action.next &&
           ! inputHeld(&slot->input[0]) && ! inputHeld(&slot->input[1]));
    // Empty list heads may still point at themselves. Clear the complete record before reuse.
    memoryZero(slot, sizeof(*slot));
}

void resetIdlePacketSlot(line_t *line, line_dispatch_slot_t *slot)
{
    if (line->is_packet_line && ! slot->progress.next && ! slot->input[0].pending && ! slot->input[1].pending)
        resetDispatchSlot(slot);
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
    discard dispatchWorker(line);
    return slotInput(line, self, upstream)->payloads;
}

bool tunnelReceiverPayloadPending(tunnel_t *self, line_t *line, bool upstream)
{
    return tunnelReceiverPayloadCount(self, line, upstream) != 0;
}

static size_t queueLength(const struct list_head *queue)
{
    if (! queueHasEntries(queue))
        return 0;
    size_t                  count = 0;
    const struct list_node *node;
    list_for_each(node, queue)
    {
        ++count;
    }
    return count;
}

size_t lineRunnableEventCount(const line_t *line)
{
    if (line->is_packet_line)
        return line->backlog_count;

    size_t count = queueLength(&line->actions);
    if (! queueHasEntries(&line->ready_receivers))
        return count;

    const struct list_node *node;
    list_for_each(node, &line->ready_receivers)
    {
        const line_dispatch_slot_t *slot = list_entry(node, line_dispatch_slot_t, ready);
        count += queueLength(&slot->controls);
        if (slot->candidate->transition)
            ++count;

        // All eligible Payloads count together. A trailing Finish waits for the last one.
        for (unsigned up = 0; up < 2; ++up)
        {
            const tunnel_input_t *input = &slot->input[up];
            if (input->eligible)
                count += input->payloads ? input->payloads : 1;
        }
    }
    return count;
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

static bool reservePacketEvent(worker_t *worker, const tunnel_dispatch_entry_t *event, buffer_budget_cost_t *cost)
{
    if (! event->payload)
        return true;

    packet_queue_stats_t *stats = &worker->dispatch.packet_queues[event->upstream];
    assert(stats->charge <= kPacketQueueMaxCharge);
    const size_t available = kPacketQueueMaxCharge - stats->charge;
    const size_t charge    = sbufGetQueueCharge(event->payload);
    if (UNLIKELY(stats->count >= kPacketQueueMaxEntries || available < sizeof(*event) ||
                 charge > available - sizeof(*event)))
    {
        if (stats->drops != UINT64_MAX)
            ++stats->drops;
        return false;
    }

    // Queued packets spend one dispatch turn and leave the stream byte allowance intact.
    cost->charge = charge + sizeof(*event);
    ++stats->count;
    stats->charge += cost->charge;
    stats->peak_count  = max(stats->peak_count, stats->count);
    stats->peak_charge = max(stats->peak_charge, stats->charge);
    return true;
}

static bool reserveNormalEvent(line_t *line, const tunnel_dispatch_entry_t *event, buffer_budget_cost_t *cost)
{
    if (! event->payload)
        return queuedControls(line) < kLineControlReserve / sizeof(*event);

    const bool        upstream = event->upstream;
    line_direction_t *dir      = &line->directions[upstream];
    if (! bufferbudgetTryGetCost(event->payload, cost))
        return false;
    const size_t context = event->delivery.context_size;
    if (context > SIZE_MAX - sizeof(*event) || cost->charge > SIZE_MAX - sizeof(*event) - context)
        return false;
    cost->charge += sizeof(*event) + context;
    const bool parked = dir->parked || inputHeld(slotInput(line, event->start, upstream));
    // A receiver can consume the last held item and refill this direction
    // before its cursor closes. Observe the actual low point first.
    dispatchUpdateProducerLimits(line, upstream);
    if (! acquireData(dir, *cost, parked))
        return false;
    dir->queued.charge += cost->charge;
    dir->queued.bytes += cost->bytes;
    return true;
}

/* A transition waits for both directions. Once first in the mixed
 * queue it precedes every other choice here. Until then a later control
 * or reply can still release an older blocked input. */
static tunnel_dispatch_entry_t *receiverCandidate(const line_dispatch_slot_t *slot)
{
    if (slot->transition && slot->pending.next == &slot->transition->slot)
        return slot->transition;

    tunnel_dispatch_entry_t *first =
        queueHasEntries(&slot->controls) ? list_first_entry(&slot->controls, tunnel_dispatch_entry_t, channel) : NULL;
    for (unsigned up = 0; up < 2; ++up)
    {
        const tunnel_input_t *input = &slot->input[up];
        if (! input->eligible)
            continue;
        tunnel_dispatch_entry_t *head = list_first_entry(&input->queued, tunnel_dispatch_entry_t, channel);
        if (! first || head->sequence < first->sequence)
            first = head;
    }
    return first;
}

/* Only a change of candidate can move this receiver. Restoring its
 * original sequence visits at most the other ready slots on the line. */
static void refreshReceiver(line_t *line, line_dispatch_slot_t *slot)
{
    tunnel_dispatch_entry_t *first = receiverCandidate(slot);
    if (slot->candidate == first)
        return;

    dispatchUnlink(&slot->ready);
    slot->candidate = first;
    if (! first)
        return;

    struct list_node *before = queueHead(&line->ready_receivers);
    struct list_node *node;
    list_for_each_prev(node, &line->ready_receivers)
    {
        if (list_entry(node, line_dispatch_slot_t, ready)->candidate->sequence < first->sequence)
            break;
        before = node;
    }
    list_add_tail(&slot->ready, before);
}

static void refreshInput(line_t *line, line_dispatch_slot_t *slot, bool upstream)
{
    tunnel_input_t   *input  = &slot->input[upstream];
    line_direction_t *dir    = &line->directions[upstream];
    const bool        held   = inputHeld(input);
    const size_t      parked = held ? input->payloads : 0;
    dir->parked              = dir->parked - input->parked + parked;
    input->parked            = parked;

    // A gate alone cannot delay Finish. A successor's Init can, even
    // when the final input has already moved to that successor.
    if (freshSlot(line, slot->target))
        input->eligible = false;
    else if (input->payloads)
        input->eligible = ! held && ! (upstream && slot->hold_uploads);
    else
        input->eligible = input->finish && ! slot->init_held;

    // Both neighbors may leave with eligible input still at this slot.
    // If replay blocks again, neither parked Finish can drive cleanup.
    if (slot->cancel_drain && ! slot->init_held && ! slot->cleaning && ! line->aborting && ! slotHasEligibleInput(slot))
        dispatchScheduleAction(line, slot);
}

void dispatchUpdateInput(line_t *line, tunnel_t *t, bool upstream)
{
    line_dispatch_slot_t *slot   = dispatchSlot(line, t);
    line_direction_t     *dir    = &line->directions[upstream];
    const bool            parked = dir->parked != 0;
    refreshInput(line, slot, upstream);
    refreshReceiver(line, slot);
    if (parked != (dir->parked != 0) && ! observeCost(dir, dir->data.charge, dir->parked != 0))
        dispatchFailInput(line, t, upstream, kLineFailureCapacity);
    dispatchSchedule(getCurrentWorker(), line);
    dispatchNotify(line, upstream);
    dispatchWakeProgress(line);
}

/* Keep an empty gate visible to worker drain exactly once. */
void dispatchSetInputGate(line_t *line, tunnel_t *t, bool upstream, uint8_t mask, bool block)
{
    line_dispatch_slot_t *slot     = bindDispatchSlot(line, t);
    tunnel_input_t       *input    = &slot->input[upstream];
    const uint8_t         previous = input->gates;
    input->gates                   = block ? previous | mask : previous & ~mask;
    if (previous == input->gates)
        return;

    if (! previous)
    {
        ++line->blocked_inputs;
        if (upstream && slot->init_held)
            slot->hold_uploads = true;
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
    return list_first_entry(&line->ready_receivers, line_dispatch_slot_t, ready)->candidate;
}

static bool orderedInput(const tunnel_dispatch_entry_t *entry)
{
    return entry->kind == kTunnelFlowPayload || entry->kind == kTunnelFlowFinish;
}

static void linkReceiverEvent(line_dispatch_slot_t *slot, tunnel_dispatch_entry_t *entry)
{
    line_t         *line  = entry->line;
    const bool      up    = entry->upstream;
    tunnel_input_t *input = &slot->input[up];
    list_add_tail(&entry->slot, queueHead(&slot->pending));
    if (entry->transition)
    {
        assert(! slot->transition);
        slot->transition = entry;
    }
    else if (orderedInput(entry))
    {
        list_add_tail(&entry->channel, queueHead(&input->queued));
        if (entry->payload != NULL)
        {
            ++line->directions[up].payloads;
            ++input->payloads;
        }
        else
        {
            assert(! input->finish);
            input->finish = true;
        }
        refreshInput(line, slot, up);
    }
    else
    {
        list_add_tail(&entry->channel, queueHead(&slot->controls));
        if (entry->kind == kTunnelFlowInit)
            line->pending_init = entry->start;
    }
    refreshReceiver(line, slot);
}

static void unlinkReceiverEvent(line_dispatch_slot_t *slot, tunnel_dispatch_entry_t *entry)
{
    line_t         *line  = entry->line;
    const bool      up    = entry->upstream;
    tunnel_input_t *input = &slot->input[up];
    list_del(&entry->slot);
    if (entry->transition)
    {
        assert(slot->transition == entry);
        slot->transition = NULL;
    }
    else if (orderedInput(entry))
    {
        list_del(&entry->channel);
        if (entry->payload != NULL)
        {
            --line->directions[up].payloads;
            --input->payloads;
        }
        else
            input->finish = false;
        refreshInput(line, slot, up);
    }
    else
    {
        list_del(&entry->channel);
        if (entry->kind == kTunnelFlowInit)
            line->pending_init = NULL;
    }
    refreshReceiver(line, slot);
}

tunnel_dispatch_entry_t *dispatchEnqueue(const tunnel_dispatch_entry_t *event)
{
    worker_t            *worker = getCurrentWorker();
    line_t              *line   = event->line;
    buffer_budget_cost_t cost   = {0};
    if (line->is_packet_line)
    {
        // The caller recycles a refused packet. The shared line stays live.
        if (! reservePacketEvent(worker, event, &cost))
            return NULL;
    }
    else if (! reserveNormalEvent(line, event, &cost))
    {
        dispatchFailInput(line, event->start, event->upstream, kLineFailureCapacity);
        return NULL;
    }

    tunnel_dispatch_entry_t *entry = memoryAllocate(sizeof(*entry));
    *entry                         = *event;
    entry->cost                    = cost;
    if (entry->delivery.context_size)
    {
        entry->delivery.context = memoryAllocate(entry->delivery.context_size);
        memoryCopy(entry->delivery.context, event->delivery.context, entry->delivery.context_size);
    }
    if (line->backlog_count++ == 0)
    {
        lineRef(line);
        line->next_sequence = 0;
    }
    entry->sequence = ++line->next_sequence;
    list_add_tail(&entry->order, queueHead(&line->events));

    const bool            up   = entry->upstream;
    line_dispatch_slot_t *slot = bindDispatchSlot(line, entry->start);
    ++slot->input[up].pending;
    if (! line->is_packet_line)
        linkReceiverEvent(slot, entry);
    dispatchSchedule(worker, line);
    // A producer can reach high water while parked on pressure alone.
    if (! line->is_packet_line && entry->payload)
        dispatchUpdateProducerLimits(line, up);
    dispatchNotify(line, up);
    return entry;
}

/* A delivered buffer moves into the view. A canceled buffer is released
 * here. In both paths the grant copy stays charged until settlement. */
void dispatchUnlinkEvent(tunnel_dispatch_entry_t *entry, bool transfer)
{
    worker_t             *worker = getCurrentWorker();
    line_t               *line  = entry->line;
    const bool            up    = entry->upstream;
    line_dispatch_slot_t *slot  = dispatchSlot(line, entry->start);
    tunnel_input_t       *input = &slot->input[up];
    assert(input->pending && line->backlog_count && lineIsAlive(line));
    --input->pending;
    list_del(&entry->order);
    if (line->is_packet_line)
    {
        if (entry->payload)
        {
            packet_queue_stats_t *stats = &worker->dispatch.packet_queues[up];
            assert(stats->count && stats->charge >= entry->cost.charge);
            --stats->count;
            stats->charge -= entry->cost.charge;
        }
        resetIdlePacketSlot(line, slot);
    }
    else
    {
        unlinkReceiverEvent(slot, entry);
        if (entry->payload)
        {
            line_direction_t *dir = &line->directions[up];
            dir->queued.charge -= entry->cost.charge;
            dir->queued.bytes -= entry->cost.bytes;
            buffer_budget_cost_t release = transfer ? (buffer_budget_cost_t) {.charge = sizeof(*entry)} : entry->cost;
            if (! transfer)
                release.charge -= entry->delivery.context_size;
            dispatchInputRelease(line, up, release);
        }
    }
    entry->release_line = --line->backlog_count == 0;
    dispatchSchedule(worker, line);
    // During transfer the buffer has left the queue but has yet to enter
    // the receiving frame. Sample after consumption or rejection instead.
    if (! line->is_packet_line && entry->payload && ! transfer)
        dispatchUpdateProducerLimits(line, up);
}
