#include "WireGuardServer/structure.h"
#include "loggers/network_logger.h"

static void packetInit(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard   arg2;
    discard   arg3;
    tunnel_t *t     = arg1;
    server_t *state = tunnelGetState(t);
    if (! atomicLoad(&state->dispatch.open))
        return;
    line_t *line = tunnelchainGetWorkerPacketLine(t->chain, ((worker_t *) worker)->wid);
    tunnelNextUpstreamInit(t, line);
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

    // Every routed server needs its own Init. Queue it before any onStart
    // hook can activate a reader, regardless of chain storage order.
    for (wid_t wid = 0; wid < t->chain->workers_count; ++wid)
    {
        const worker_message_submit_result_e result =
            sendWorkerMessageForceQueueWithCleanup(wid, packetInit, NULL, t, NULL, NULL);
        if (result != kWorkerMessageSubmitAccepted)
        {
            LOGF("WireGuardServer: failed to admit packet-side Init on worker %u", (unsigned int) wid);
            startupFailureRecord(1);
            return;
        }
    }
}
