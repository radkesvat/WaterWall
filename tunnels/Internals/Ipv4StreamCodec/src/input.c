#include "Ipv4StreamCodec/input.h"

#include "wwapi.h"

/* Each admitted read has at least one byte. Even the largest possible
 * power-of-two ring with a spare slot fits STC's signed allocation size. */
_Static_assert(kIpv4StreamNestedBytes <= PTRDIFF_MAX / (2 * sizeof(ipv4stream_batch_t)),
               "IPv4 pending input ring exceeds STC allocation range");

enum
{
    kIpv4StreamCachedPendingReads = 15, // One active read and a 16-slot ring with one spare.
    // Charge a record and a queue pointer per read, independently of ring capacity.
    kIpv4StreamBatchCharge = sizeof(ipv4stream_batch_t) + sizeof(void *)
};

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
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), batch.buf);
        bufferbudgetRelease(&input->budget, batch.cost);
    }
    ipv4stream_batch_queue_t_drop(&input->pending);
    bufferbudgetRelease(&input->budget, input->active_cost);
    bufferbudgetAssertEmpty(&input->budget);
    *input = (ipv4stream_input_t) {0};
}

void ipv4streamInputReset(ipv4stream_input_t *input)
{
    ipv4streamInputDestroy(input);
    ipv4streamInputInit(input);
}

ipv4stream_input_result_t ipv4streamInputAdmit(ipv4stream_input_t *input, buffer_stream_t *stream, sbuf_t *buf)
{
    assert(stream->pool != NULL && ! sbufIsSplice(buf));
    if (sbufGetLength(buf) == 0)
    {
        bufferpoolReuseBuffer(stream->pool, buf);
        return kIpv4StreamInputEmpty;
    }
    if (! input->draining && bufferstreamGetLength(stream) > UINT32_MAX - sbufGetLength(buf))
        return kIpv4StreamInputRejected;

    if (! input->draining)
    {
        assert(! ipv4streamInputHasPending(input));
        // Reuse the reader hold while accepting a fresh, full-size read.
        // Its parser takes over any pending release of the previous hold.
        if (input->paused)
            discard wloopDeferCancel(getCurrentWorkerLoop(), &input->wake);
        input->draining = true;
        bufferstreamPush(stream, buf);
        return kIpv4StreamInputDrain;
    }

    ipv4stream_batch_t batch = {.buf = buf, .cost = bufferbudgetGetCost(buf)};
    if (batch.cost.charge > SIZE_MAX - kIpv4StreamBatchCharge)
        return kIpv4StreamInputRejected;
    batch.cost.charge += kIpv4StreamBatchCharge;
    if (! bufferbudgetTryAcquire(&input->budget, batch.cost))
        return kIpv4StreamInputRejected;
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
    bufferbudgetRelease(&input->budget, input->active_cost);
    if (ipv4streamInputHasPending(input))
    {
        const ipv4stream_batch_t batch = ipv4stream_batch_queue_t_pull(&input->pending);
        input->active_cost             = batch.cost;
        bufferstreamPush(stream, batch.buf);
        return;
    }
    if (ipv4stream_batch_queue_t_capacity(&input->pending) > kIpv4StreamCachedPendingReads)
        ipv4stream_batch_queue_t_take(&input->pending, ipv4stream_batch_queue_t_init());
    input->active_cost = (buffer_budget_cost_t) {0};
    input->draining    = false;
}

bool ipv4streamInputDefer(ipv4stream_input_t *input, buffer_stream_t *stream, tunnel_t *owner, line_t *carrier,
                          WLoopDeferredFn run)
{
    assert((input->draining || input->paused) && ! wloopDeferPending(&input->wake));
    if (input->draining)
    {
        const size_t bytes  = bufferstreamGetLength(stream);
        const size_t charge = bufferstreamGetCharge(stream);
        if (bytes > kIpv4StreamDeferredBytes || charge > kIpv4StreamDeferredCharge - kIpv4StreamBatchCharge)
            return false;
        if (input->ready != NULL &&
            (sbufGetLength(input->ready) > kIpv4StreamDeferredBytes - bytes ||
             sbufGetQueueCharge(input->ready) > kIpv4StreamDeferredCharge - charge - kIpv4StreamBatchCharge))
            return false;
    }

    input->owner   = owner;
    input->carrier = carrier;
    return wloopDefer(getCurrentWorkerLoop(), &input->wake, run, input);
}
