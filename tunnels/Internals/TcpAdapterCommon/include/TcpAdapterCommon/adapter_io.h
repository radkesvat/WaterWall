#pragma once

#include "adapter_write_queue.h"
#include "wloop.h"

/* Enter from a connect or write-completion callback on the socket owner.
 * Successful writes can call back inline. Suppress that path until a short
 * write needs it again. Terminal notification waits for the outer return. */
WW_MUST_USE static inline awq_write_result_t tcpAdapterDrainWrites(wio_t *io, adapter_write_queue_t *queue,
                                                                   wwrite_cb complete)
{
    wioSetCallBackWrite(io, NULL);
    awqReleaseCompleted(queue);
    buffer_pool_t *pool = wloopGetBufferPool(weventGetLoop(io));
    sbuf_t        *buf;
    while ((buf = awqNextToWrite(queue, pool)) != NULL)
    {
        const uint32_t           bytes  = sbufGetLength(buf);
        const int                nwrite = wioWriteWithHint(io, buf, awqGetQueuedBytes(queue) != 0);
        const awq_write_result_t result = awqAfterWrite(queue, nwrite, bytes, wioGetWriteBufSize(io));
        if (result == kAwqWriteBlocked)
            wioSetCallBackWrite(io, complete);
        if (result != kAwqWriteComplete)
            return result;
    }
    return kAwqWriteComplete;
}

/* The adapter is taking responsibility for cleanup, including if Finish
 * beats a pending socket notification. Leave no callback targeting its slot. */
static inline void tcpAdapterDetach(wio_t *io)
{
    wioSetCallBackClose(io, NULL);
    wioSetCallBackWrite(io, NULL);
    wioSetCallBackRead(io, NULL);
    wioSetCallBackConnect(io, NULL);
    weventSetUserData(io, NULL);
}

/* Flush a live transport once. The slot destructor owns any unsent suffix. */
static inline void tcpAdapterDetachAndFlush(wio_t *io, adapter_write_queue_t *queue)
{
    tcpAdapterDetach(io);
    if (wioIsClosed(io))
        return;

    buffer_pool_t *pool = wloopGetBufferPool(weventGetLoop(io));
    sbuf_t        *buf;
    while ((buf = awqPopForFinish(queue, pool)) != NULL)
    {
        if (wioWriteWithHint(io, buf, awqGetQueuedBytes(queue) != 0) < 0)
            return;
    }
}
