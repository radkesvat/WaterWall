#pragma once

#include "fixtures/managed_lines.h"
#include "tunnel_dispatch.h"
#include "wevent.h"
#include "wloop_internal.h"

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
