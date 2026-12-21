#include "Ipv4StreamCodec/input.h"

#include "wwapi.h"

/* Each admitted read has at least one byte. Even the largest possible
 * power-of-two ring with a spare slot fits STC's signed allocation size. */
_Static_assert(kIpv4StreamNestedBytes <= PTRDIFF_MAX / (2 * sizeof(ipv4stream_batch_t)),
               "IPv4 pending input ring exceeds STC allocation range");

enum
{
    kIpv4StreamCachedPendingReads = 15 // One active read and a 16-slot ring with one spare.
};

static size_t ipv4streamBatchCharge(const ipv4stream_batch_t *batch)
{
    /* Charge one pointer of queue overhead per read, even while active.
     * Admission and Pause thresholds must be independent of ring capacity. */
    size_t charge = sizeof(*batch) + sizeof(void *);
    if (batch->packet_route != NULL)
        charge += routingcontextSnapshotCharge(batch->packet_route);
    if (batch->reply_route != NULL)
        charge += routingcontextSnapshotCharge(batch->reply_route);
    return charge;
}

routing_context_t *ipv4streamInputCopyRoute(const routing_context_t *route)
{
    if (route == NULL)
        return NULL;
    routing_context_t *copy = memoryAllocate(sizeof(*copy));
    *copy                   = routingcontextSnapshot(route);
    return copy;
}

static void ipv4streamReleaseBatch(ipv4stream_input_t *input, ipv4stream_batch_t *batch)
{
    if (batch->buf != NULL)
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), batch->buf);
    lineDiscardPayloadRoute(batch->packet_route);
    lineDiscardPayloadRoute(batch->reply_route);
    bufferbudgetRelease(&input->budget, batch->cost);
    *batch = (ipv4stream_batch_t) {0};
}

void ipv4streamInputInit(ipv4stream_input_t *input)
{
    *input = (ipv4stream_input_t) {0};
    bufferbudgetInit(&input->budget,
                     (buffer_budget_cost_t) {.bytes = kIpv4StreamNestedBytes, .charge = kIpv4StreamNestedCharge});
}

void ipv4streamInputDestroy(ipv4stream_input_t *input)
{
    if (wloopDeferPending(&input->wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &input->wake);
    if (input->ready != NULL)
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), input->ready);
    while (ipv4streamInputHasPending(input))
    {
        ipv4stream_batch_t batch = ipv4stream_batch_queue_t_pull(&input->pending);
        ipv4streamReleaseBatch(input, &batch);
    }
    ipv4stream_batch_queue_t_drop(&input->pending);
    ipv4streamReleaseBatch(input, &input->active);
    bufferbudgetAssertEmpty(&input->budget);
    *input = (ipv4stream_input_t) {0};
}

void ipv4streamInputReset(ipv4stream_input_t *input)
{
    ipv4streamInputDestroy(input);
    ipv4streamInputInit(input);
}

ipv4stream_input_result_t ipv4streamInputAdmit(ipv4stream_input_t *input, buffer_stream_t *stream, sbuf_t *buf,
                                               line_t *packet_line, line_t *reply_line)
{
    assert(stream->pool != NULL && ! sbufIsSplice(buf));
    if (sbufGetLength(buf) == 0)
    {
        bufferpoolReuseBuffer(stream->pool, buf);
        return kIpv4StreamInputEmpty;
    }
    if (! input->draining && bufferstreamGetLength(stream) > UINT32_MAX - sbufGetLength(buf))
        return kIpv4StreamInputRejected;

    ipv4stream_batch_t batch = {.packet_route = lineCapturePayloadRoute(packet_line),
                                .reply_route  = reply_line == NULL ? NULL : lineCapturePayloadRoute(reply_line)};
    if (! input->draining)
    {
        assert(! ipv4streamInputHasPending(input) && input->active.packet_route == NULL);
        // Reuse the reader hold while accepting a fresh, full-size read.
        // Its parser takes over any pending release of the previous hold.
        if (input->paused)
            discard wloopDeferCancel(getCurrentWorkerLoop(), &input->wake);
        input->active   = batch;
        input->draining = true;
        bufferstreamPush(stream, buf);
        return kIpv4StreamInputDrain;
    }

    const size_t               extra = ipv4streamBatchCharge(&batch);
    const buffer_budget_cost_t cost  = bufferbudgetGetCost(buf);
    if (cost.charge > SIZE_MAX - extra ||
        ! bufferbudgetTryAcquire(&input->budget, (buffer_budget_cost_t) {cost.bytes, cost.charge + extra}))
    {
        ipv4streamReleaseBatch(input, &batch);
        return kIpv4StreamInputRejected;
    }
    batch.cost = (buffer_budget_cost_t) {cost.bytes, cost.charge + extra};
    batch.buf  = buf;
    ipv4stream_batch_queue_t_push(&input->pending, batch);
    return kIpv4StreamInputQueued;
}

void ipv4streamInputAdvance(ipv4stream_input_t *input, buffer_stream_t *stream)
{
    assert(input->draining && input->ready == NULL);
    assert(bufferstreamGetLength(stream) < kMaxAllowedPacketLength);
    const bool settled = bufferstreamSettleRetained(stream, kIpv4StreamIncompleteCharge);
    assert(settled);
    discard settled;
    ipv4streamReleaseBatch(input, &input->active);
    if (ipv4streamInputHasPending(input))
    {
        input->active = ipv4stream_batch_queue_t_pull(&input->pending);
        bufferstreamPush(stream, input->active.buf);
        input->active.buf = NULL;
        return;
    }
    if (ipv4stream_batch_queue_t_capacity(&input->pending) > kIpv4StreamCachedPendingReads)
        ipv4stream_batch_queue_t_take(&input->pending, ipv4stream_batch_queue_t_init());
    input->draining = false;
}

bool ipv4streamInputDefer(ipv4stream_input_t *input, buffer_stream_t *stream, tunnel_t *owner, line_t *carrier,
                          WLoopDeferredFn run)
{
    assert((input->draining || input->paused) && ! wloopDeferPending(&input->wake));
    if (input->draining)
    {
        const size_t bytes  = bufferstreamGetLength(stream);
        const size_t charge = bufferstreamGetCharge(stream);
        const size_t extra  = ipv4streamBatchCharge(&input->active);
        if (bytes > kIpv4StreamDeferredBytes || charge > kIpv4StreamDeferredCharge ||
            extra > kIpv4StreamDeferredCharge - charge)
            return false;
        if (input->ready != NULL && (sbufGetLength(input->ready) > kIpv4StreamDeferredBytes - bytes ||
                                     sbufGetQueueCharge(input->ready) > kIpv4StreamDeferredCharge - charge - extra))
            return false;
    }

    input->owner   = owner;
    input->carrier = carrier;
    return wloopDefer(getCurrentWorkerLoop(), &input->wake, run, input);
}
