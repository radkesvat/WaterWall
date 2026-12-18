#pragma once

#include "fixtures/managed_lines.h"

/* Each fixture binds its real neighbors before indexing. Protocol-focused
 * fixtures can install a partial-handshake Init to exercise a parser in
 * isolation. All subsequent deliveries and retirement use public helpers. */
static inline tunnel_chain_t *httpTestChain(tunnel_t *http)
{
    tunnel_t *path[] = {http->prev, http, http->next};
    return twfChainCreate(path, ARRAY_SIZE(path), false);
}

static inline line_t *httpTestLine(tunnel_t *owner)
{
    line_t *line = twfObservedLine(owner);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    return line;
}

/* Vary charge independently of the payload by one padding alignment. */
static inline sbuf_t *httpTestChargedBuffer(size_t charge)
{
    const uint16_t padding  = 64 + charge % 64;
    const size_t   overhead = sizeof(sbuf_t) + kSbufAllocationAlignment + padding;
    twfRequire(charge > overhead, "HTTP allocation too small");
    sbuf_t *buf = twfTrackAcquired(sbufCreateWithPadding(charge - overhead, padding));
    twfRequire(sbufGetQueueCharge(buf) == charge, "HTTP charge fixture geometry changed");
    return buf;
}

/* Called by independent fixture roots only. A 4 MiB one-shot receive can
 * cross several dispatcher turns before the final body slice arrives. */
static inline void httpTestSettle(wloop_t *loop)
{
    for (unsigned i = 0; wloopDeferPending(&GSTATE.workers[0].dispatch.wake); ++i)
        twfRequire(i < 256 && wloopProcessEvents(loop, 0) >= 0, "HTTP dispatch failed to settle");
}
