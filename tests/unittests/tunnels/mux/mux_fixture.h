#pragma once

#include "fixtures/managed_lines.h"
#include "fixtures/worker_shutdown.h"
#include "tunnel_dispatch.h"
#include "wevent.h"
#include "wloop_internal.h"

/* For a single Mux instance. Paired fixtures quiesce both instances
 * before draining the shared worker. */
static inline void muxTestQuiesceWorker(tunnel_t *mux, worker_t *worker)
{
    twfBeginWorkerQuiesce(worker);
    mux->onWorkerQuiesce(mux, worker->wid, wwLifecycleProcessShutdown());
}

static inline void muxTestDrainWorker(tunnel_t *mux, worker_t *worker)
{
    if (worker->dispatch.phase == kDispatchRunning)
        muxTestQuiesceWorker(mux, worker);
    if (worker->dispatch.phase == kDispatchQuiesced)
        twfDrainWorkerDispatch(worker);
}

static inline void muxTestStopWorker(tunnel_t *mux, worker_t *worker)
{
    muxTestDrainWorker(mux, worker);
    mux->onWorkerStop(mux, worker->wid, wwLifecycleProcessShutdown());
}

/* Enter only from a fixture root. A wake can leave another dispatch
 * quantum or a pressure reconciliation for the following worker turn. */
static inline void muxTestSettle(void)
{
    wloop_t *loop = getCurrentWorkerLoop();
    for (unsigned i = 0; ! list_empty(&loop->deferred) || ! list_empty(&loop->deferred_ready); ++i)
    {
        twfRequire(i < 256, "mux owner work did not settle");
        twfRequire(wloopProcessEvents(loop, 0) >= 0, "could not run the mux owner loop");
    }
}
