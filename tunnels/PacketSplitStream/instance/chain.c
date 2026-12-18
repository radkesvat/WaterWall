#include "structure.h"

#include "loggers/network_logger.h"

void packetsplitstreamTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain)
{
    packetsplitstream_tstate_t *state = tunnelGetState(t);

    state->up_tunnel   = state->up_node->instance;
    state->down_tunnel = state->down_node->instance;

    if (state->up_tunnel == NULL || state->down_tunnel == NULL)
    {
        LOGF("PacketSplitStream: referenced up/down tunnel instances are not available");
        startupFailureRecord(1);
        return;
    }

    if (state->up_tunnel == state->down_tunnel)
    {
        LOGF("PacketSplitStream: up/down tunnel instances must be different");
        startupFailureRecord(1);
        return;
    }

    if ((state->up_tunnel->prev != NULL && state->up_tunnel->prev != t) ||
        (state->down_tunnel->prev != NULL && state->down_tunnel->prev != t))
    {
        LOGF("PacketSplitStream: configured up/down nodes are already bound to another previous tunnel");
        startupFailureRecord(1);
        return;
    }

    if (t->next != NULL && t->next != state->down_tunnel)
    {
        LOGF("PacketSplitStream: tunnel already has a different chained next tunnel");
        startupFailureRecord(1);
        return;
    }

    tunnelBindDown(t, state->up_tunnel);
    tunnelBind(t, state->down_tunnel);
    tunnelchainInsert(chain, t);
    if (startupFailurePending())
        return;

    if (state->down_tunnel->chain != NULL)
    {
        if (state->down_tunnel->chain != chain)
            tunnelchainCombine(state->down_tunnel->chain, chain);
    }
    else
    {
        state->down_tunnel->onChain(state->down_tunnel, chain);
    }
    if (startupFailurePending())
        return;

    // A successful merge may have consumed the original chain.
    chain = tunnelGetChain(t);

    if (state->up_tunnel->chain != NULL)
    {
        if (state->up_tunnel->chain != chain)
        {
            tunnelchainCombine(chain, state->up_tunnel->chain);
        }
    }
    else
    {
        state->up_tunnel->onChain(state->up_tunnel, chain);
    }
    if (startupFailurePending())
        return;

    // Each branch may insert internal tunnels in front of itself while chaining;
    // drive the branch entries bound directly below us, not the raw instances.
    tunnel_t *up_entry   = tunnelGetBranchEntry(t, state->up_tunnel);
    tunnel_t *down_entry = tunnelGetBranchEntry(t, state->down_tunnel);
    if (up_entry == NULL || down_entry == NULL)
    {
        LOGF("PacketSplitStream: configured up/down node is not reachable from the split tunnel");
        startupFailureRecord(1);
        return;
    }
    state->up_tunnel   = up_entry;
    state->down_tunnel = down_entry;
}
