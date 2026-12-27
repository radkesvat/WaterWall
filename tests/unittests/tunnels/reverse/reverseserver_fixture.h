#pragma once

#include "ReverseServer/structure.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"

/* Both inlets share one endpoint with distinct return paths. The user
 * inlet can have a separate listener bound behind it to exercise a relay. */
static tunnel_chain_t *serverFixtureChain(tunnel_t *peers, tunnel_t *users, tunnel_t *server)
{
    tunnelBind(peers, server);
    tunnelBindUp(users, server);
    server->fnInitU            = reverseserverTunnelUpstreamInit;
    server->fnPayloadU         = reverseserverTunnelUpstreamPayload;
    server->fnPauseU           = reverseserverTunnelUpstreamPause;
    server->fnResumeU          = reverseserverTunnelUpstreamResume;
    server->onLineCleanup      = reverseserverCleanup;
    server->fnFinishU          = reverseserverTunnelUpstreamFinish;
    reverseserver_tstate_t *ts = tunnelGetState(server);
    atomic_init(&ts->workers[0].users.count, 0);
    atomic_init(&ts->workers[0].reverse_links.count, 0);
    atomic_init(&ts->workers[0].incoming, 0);
    tunnel_t *path[] = {peers, server, users, users->prev};
    return twfChainCreate(path, ARRAY_SIZE(path) - (users->prev == NULL), false);
}

static line_t *createTcpLine(tunnel_t *owner)
{
    line_t *line = twfObservedLine(owner);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    return line;
}

/* Drive only the owner root between external submissions. A replay may
 * have to wait for pressure or Finish behind a dispatcher yield. */
static void settleReplay(void)
{
    for (unsigned i = 0; i < 64; ++i)
    {
        const int callbacks = wloopProcessEvents(getCurrentWorkerLoop(), 0);
        twfRequire(callbacks >= 0, "ReverseServer owner loop failed");
        if (callbacks == 0)
            return;
    }
    twfRequire(false, "ReverseServer replay did not settle");
}
