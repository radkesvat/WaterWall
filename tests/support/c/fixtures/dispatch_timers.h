#pragma once

#include "global_state.h"
#include "tunnel_dispatch.h"

/* A worker keeps its one closing-table timer after the last close.
 * Component assertions count their own timers separately. */
static inline uint32_t twfComponentTimers(wloop_t *loop)
{
    const worker_t *worker = getWorker((wid_t) wloopGetWID(loop));
    const bool closing = worker->loop == loop && worker->dispatch.closing && worker->dispatch.phase == kDispatchRunning;
    const uint32_t count = wloopNTimers(loop);
    assert(! closing || count);
    return count - (uint32_t) closing;
}
