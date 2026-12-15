#include "structure.h"

#include "loggers/network_logger.h"

/* Binds the fixed fallback branch exactly like HttpProxyServer: a distinct, unbound
 * stream branch that cannot lead back to this node. */
static void bindFallback(tunnel_t *t)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    if (ts->fallback_node == NULL || startupFailurePending())
        return;
    tunnel_t       *target = ts->fallback_node->instance;
    tunnel_chain_t *chain  = tunnelGetChain(t);
    if (target == NULL || target == t || target->prev != NULL || target->chain == chain)
        goto invalid;
    node_t *node = ts->fallback_node;
    for (unsigned count = 0; node != NULL; ++count)
    {
        if (node == tunnelGetNode(t) || count >= kMaxChainLen)
            goto invalid;
        node = node->hash_next ? nodemanagerGetConfigNodeByHash(node->node_manager_config, node->hash_next) : NULL;
    }
    tunnelBindDown(t, target);
    if (target->chain != NULL)
        tunnelchainCombine(chain, target->chain);
    else
        target->onChain(target, chain);
    if (startupFailurePending())
        return;
    ts->fallback_entry = tunnelGetBranchEntry(t, target);
    if (ts->fallback_entry != NULL)
    {
        discard tunnelchainRegisterLayerRelation(
            tunnelGetChain(t), t, kTunnelLayerSidePrev, ts->fallback_entry, kTunnelLayerSidePrev, kTunnelLayerRelationSame);
        return;
    }
invalid:
    LOGF("RdpServer: fallback requires a distinct, unbound stream branch without a cycle");
    startupFailureRecord(1);
}

void rdpserverTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain)
{
    tunnelDefaultOnChain(t, chain);
    bindFallback(t);
}
