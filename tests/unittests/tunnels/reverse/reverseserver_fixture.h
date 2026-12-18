#pragma once

#include "ReverseServer/structure.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"

/* Stand in for a peer listener and the independent user Bridge. Both
 * upstream inlets share the same endpoint, with distinct return paths. */
static tunnel_chain_t *serverFixtureChain(tunnel_t *peers, tunnel_t *users, tunnel_t *server)
{
    tunnelBind(peers, server);
    tunnelBindUp(users, server);
    server->fnInitU            = reverseserverTunnelUpStreamInit;
    server->fnPayloadU         = reverseserverTunnelUpStreamPayload;
    server->fnPauseU           = reverseserverTunnelUpStreamPause;
    server->fnResumeU          = reverseserverTunnelUpStreamResume;
    server->fnFinU             = reverseserverTunnelUpStreamFinish;
    reverseserver_tstate_t *ts = tunnelGetState(server);
    atomic_init(&ts->workers[0].users.count, 0);
    atomic_init(&ts->workers[0].reverse_links.count, 0);
    atomic_init(&ts->workers[0].incoming, 0);
    tunnel_t *path[] = {peers, server, users};
    return twfChainCreate(path, ARRAY_SIZE(path), false);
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
