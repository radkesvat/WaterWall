#pragma once

#include "adapter_write_queue.h"
#include "wloop.h"

/* A terminal write destroys the slot, including the active reservation.
 * A refusal during quiescence leaves the queue alive and blocked. Both
 * failures require an immediate return through the caller chain. */
WW_MUST_USE static inline awq_write_result_t tcpAdapterWrite(wio_t *io, adapter_write_queue_t *queue, sbuf_t *buf)
{
    const uint32_t bytes  = sbufGetLength(buf);
    const int      nwrite = wioWriteWithHint(io, buf, awqGetQueuedBytes(queue) != 0);
    if (UNLIKELY(nwrite == kWioWriteTerminal))
        return kAwqWriteFailed;
    return awqAfterWrite(queue, nwrite, bytes, wioGetWriteBufSize(io));
}

/* Suppress synchronous completion until a short write needs it again. */
WW_MUST_USE static inline awq_write_result_t tcpAdapterDrainWrites(wio_t *io, adapter_write_queue_t *queue,
                                                                   wwrite_cb complete)
{
    wioSetCallBackWrite(io, NULL);
    awqReleaseCompleted(queue);
    buffer_pool_t *pool = wloopGetBufferPool(weventGetLoop(io));
    sbuf_t        *buf;
    while ((buf = awqNextToWrite(queue, pool)) != NULL)
    {
        const awq_write_result_t result = tcpAdapterWrite(io, queue, buf);
        if (result == kAwqWriteBlocked)
            wioSetCallBackWrite(io, complete);
        if (result != kAwqWriteComplete)
            return result;
    }
    return kAwqWriteComplete;
}

/* Local cleanup takes over before a flush, close or handoff to linger. */
static inline void tcpAdapterDetach(wio_t *io)
{
    wioSetCallBackTerminal(io, NULL);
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
