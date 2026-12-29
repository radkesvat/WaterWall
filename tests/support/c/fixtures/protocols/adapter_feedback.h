#pragma once

#include "fixtures/managed_lines.h"
#include "net/tunnel_dispatch.h"
#include "wloop_internal.h"

/* Enter from an independent test root. Reserve a real worker yield with
 * exactly suffix ready lines left, without putting work on the adapter's line.
 * A subsequent custom-event wake runs before the captured fairness wake. */
typedef struct twf_adapter_yield_s
{
    tunnel_t       *owner, *peer;
    tunnel_chain_t *chain;
    line_t         *lines[kTunnelDispatchQuantum];
    unsigned        suffix;
} twf_adapter_yield_t;

static void twfYieldIgnore(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static input_result_t twfQueueYield(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(line, buf);
    twf_adapter_yield_t *test = *(twf_adapter_yield_t **) tunnelGetState(t);
    twfRequire(line == test->lines[0], "wrong yield trigger");
    // Rotation spends one turn on each line. Keep the edges open so close
    // cannot withdraw a queued signal before the captured worker pass.
    for (unsigned i = 0; i < kTunnelDispatchQuantum + test->suffix; ++i)
        tunnelPrevDownstreamEst(t, test->lines[i % kTunnelDispatchQuantum]);
    return kInputReady;
}

static inline void twfAdapterYieldStart(twf_adapter_yield_t *test, unsigned suffix)
{
    test->owner = tunnelCreate(NULL, 0, 0);
    test->peer  = tunnelCreate(NULL, sizeof(test), 0);
    twfRequire(test->owner != NULL && test->peer != NULL, "failed to create the unrelated line's endpoints");
    tunnelBind(test->owner, test->peer);
    twfRequire(suffix > 0 && suffix <= kTunnelDispatchQuantum, "invalid yield size");
    test->suffix                                         = suffix;
    *(twf_adapter_yield_t **) tunnelGetState(test->peer) = test;
    test->peer->fnInitU                                  = twfYieldIgnore;
    test->peer->fnPayloadU                               = twfQueueYield;
    test->owner->fnEstD                                  = twfYieldIgnore;
    test->chain = twfChainCreate((tunnel_t *[]) {test->owner, test->peer}, 2, false);
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
    {
        test->lines[i] = twfObservedLine(test->owner);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(test->lines[i]), IP_PROTO_TCP);
        tunnelNextUpstreamInit(test->owner, test->lines[i]);
    }
    tunnelNextUpstreamPayload(test->owner, test->lines[0], bufferpoolGetSmallBuffer(lineGetBufferPool(test->lines[0])));
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        twfRequire(lineRunnableEventCount(test->lines[i]) == (unsigned) (i < suffix),
                   "failed to leave a worker yield pending");
}

static inline void twfAdapterYieldFinish(twf_adapter_yield_t *test)
{
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
    {
        twfRequire(! lineRunnableEventCount(test->lines[i]), "worker rotation skipped a pending line");
        tunnelFailLine(test->owner, test->lines[i]);
        twfReleaseObservedLine(test->lines[i]);
    }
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
