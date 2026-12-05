/* CTest: waterwall.packetstostream_packet_finish_abort_unit and
 * waterwall.wireguardserver_packet_finish_abort_unit (Debug and Release).
 * A Finish addressed to the chain's packet line must fail before either
 * node takes its normal carrier or ingress teardown path. */
#include "loggers/network_logger.h"
#include "tunnels_abort_runtime_cases.h"
#include "wwapi.h"

#if defined(WATERWALL_ABORT_TEST_HAS_PACKETSTOSTREAM)
#include "PacketsToStream/structure.h"
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_WIREGUARDSERVER)
#include "WireGuardServer/interface.h"
#endif

static int finishPacketLine(LineTaskFnNoBuf finish)
{
    if (createNetworkLogger(NULL, true) == NULL)
        return kAbortCaseAllocationFailed;

    /* Finalization uses worker zero's ordinary buffer pool to publish padding. */
    master_pool_t *large  = masterpoolCreateWithCapacity(8);
    master_pool_t *medium = masterpoolCreateWithCapacity(8);
    master_pool_t *small  = masterpoolCreateWithCapacity(8);
    buffer_pool_t *pool   = bufferpoolCreate(large, medium, small, 4, 8192, 2048, 1024, 8192, 8192);
    if (pool == NULL)
        return kAbortCaseAllocationFailed;
    tunnel_chain_t *chain        = tunnelchainCreate(1);
    chain->contains_packet_node  = true;
    GSTATE.shortcut_buffer_pools = &pool;
    tunnelchainFinalize(chain);
    if (! tunnelchainIsFinalized(chain))
    {
        GSTATE.shortcut_buffer_pools = NULL;
        return kAbortCaseAllocationFailed;
    }

    tunnel_t tunnel = {.chain = chain};
    finish(&tunnel, tunnelchainGetWorkerPacketLine(chain, 0));
    GSTATE.shortcut_buffer_pools = NULL;
    return 0;
}

#if defined(WATERWALL_ABORT_TEST_HAS_PACKETSTOSTREAM)
int tunnelsAbortPacketsToStreamPacketFinish(void)
{
    return finishPacketLine(packetstostreamTunnelDownStreamFinish);
}
#endif

#if defined(WATERWALL_ABORT_TEST_HAS_WIREGUARDSERVER)
int tunnelsAbortWireGuardServerPacketFinish(void)
{
    return finishPacketLine(wireguardserverTunnelUpStreamFinish);
}
#endif
