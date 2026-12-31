#include "WireGuardServer/structure.h"
#include "loggers/network_logger.h"

static bool packetInitAllowed(tunnel_t *t)
{
    server_t *state = tunnelGetState(t);
    return atomicLoad(&state->dispatch.open);
}

void wireguardserverTunnelOnPrepare(tunnel_t *t)
{
    server_t *state      = tunnelGetState(t);
    state->ingress_heads = memoryAllocateZero(sizeof(*state->ingress_heads) * t->chain->workers_count);
    if (state->connection)
    {
        state->auth = state->auth_node->instance;
        if (state->auth == NULL)
        {
            LOGF("WireGuardServer: AuthenticationClient service is unavailable");
            startupFailureRecord(1);
            return;
        }
    }

    // Each routed server starts its own L3 path, even on a shared packet line.
    static const packet_init_gate_t gate = {.enter = packetInitAllowed};
    discard                         packettunnelQueueInit(t, &gate);
}
