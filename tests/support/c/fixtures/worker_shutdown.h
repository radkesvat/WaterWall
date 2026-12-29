#pragma once

#include "global_state.h"
#include "tunnel_dispatch.h"

/* For component fixtures without a NodeManager. Enter outside callbacks,
 * after the admitted turn. Run every worker quiesce hook before draining. */
static inline void twfBeginWorkerQuiesce(worker_t *worker)
{
    assert(currentThreadOwnsWorker(worker->wid));
    wloopBeginQuiesce(worker->loop);
    tunnelDispatchQuiesce(worker);
}

/* After this, drain socket owners and run the component's worker Stop hook.
 * Keep the loop, pools and chain alive until every owner has finished. */
static inline void twfDrainWorkerDispatch(worker_t *worker)
{
    assert(currentThreadOwnsWorker(worker->wid) && wloopIsQuiescing(worker->loop));
    if (worker->message_queue)
        workerMessagesCleanupPending(worker);
    wloopQuiesceNormalWork(worker->loop);
    tunnelDispatchDrain(worker);
}
