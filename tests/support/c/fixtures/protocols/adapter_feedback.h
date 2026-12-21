#pragma once

#include "fixtures/managed_lines.h"
#include "net/tunnel_dispatch.h"
#include "wloop_internal.h"

/* Enter from an independent test root. Reserve a real worker yield with
 * exactly suffix events left, without putting work on the adapter's line.
 * A subsequent custom-event wake runs before the captured fairness wake. */
typedef struct twf_adapter_yield_s
{
    tunnel_t       *owner, *peer;
    tunnel_chain_t *chain;
    line_t         *line;
} twf_adapter_yield_t;

static void twfYieldIgnore(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static void twfQueueYield(tunnel_t *t, line_t *line)
{
    const unsigned suffix = *(unsigned *) tunnelGetState(t);
    for (unsigned i = 0; i < kTunnelDispatchQuantum + suffix - 1; ++i)
        tunnelPrevDownstreamPause(t, line);
    tunnelCloseFrom(t, line, NULL);
}

static inline void twfAdapterYieldStart(twf_adapter_yield_t *test, unsigned suffix)
{
    test->owner = tunnelCreate(NULL, 0, 0);
    test->peer  = tunnelCreate(NULL, sizeof(suffix), 0);
    twfRequire(test->owner != NULL && test->peer != NULL, "failed to create the unrelated line's endpoints");
    tunnelBind(test->owner, test->peer);
    *(unsigned *) tunnelGetState(test->peer) = suffix;
    test->peer->fnInitU                      = twfQueueYield;
    test->owner->fnPauseD = test->owner->fnFinishD = twfYieldIgnore;
    test->chain                                 = twfChainCreate((tunnel_t *[]) {test->owner, test->peer}, 2, false);
    test->line                                  = twfObservedLine(test->owner);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(test->line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(test->owner, test->line);
    twfRequire(lineRunnableEventCount(test->line) == suffix, "failed to leave a worker yield pending");
}

static inline void twfAdapterYieldFinish(twf_adapter_yield_t *test)
{
    twfReleaseObservedLine(test->line);
    twfChainDestroy(test->chain);
    tunnelDestroy(test->peer);
    tunnelDestroy(test->owner);
}

typedef enum twf_adapter_entry_e
{
    kAdapterDirect,
    kAdapterWake,
    kAdapterAfterYield
} twf_adapter_entry_t;
