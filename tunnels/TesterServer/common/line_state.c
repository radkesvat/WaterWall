#include "structure.h"

#include "loggers/network_logger.h"

/* A Bridge can deliver packet Init before the worker preparation turn.
 * Never overwrite replies that are already waiting for packet Resume. */
void testerserverPreparePacketLine(testerserver_lstate_t *ls)
{
    const size_t queued = bufferqueueGetEntryCount(&ls->response_queue);
    if (queued < kTesterServerChunkCount)
    {
        /* Reserve the fixed chunk table once, including any earlier replies.
         * This small, constant total always has representable geometry. */
        const bool reserved = bufferqueueReserveExtra(&ls->response_queue, kTesterServerChunkCount - queued);
        assert(reserved);
        discard reserved;
    }
}

void testerserverLinestateDestroy(testerserver_lstate_t *ls)
{
    bufferqueueDestroy(&ls->response_queue);

    lineZeroState(ls, sizeof(*ls));
}
