#include "structure.h"

#include "loggers/network_logger.h"

void muxclientTunnelUpstreamInit(tunnel_t *t, line_t *child_l)
{
    address_context_t *destination = lineGetDestinationAddressContext(child_l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, child_l);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    muxclient_lstate_t *child_ls = lineGetState(child_l, t);
    // The Init frame protects this borrowed child. Publish its state before
    // parent selection can submit companion calls, even before it has a CID.
    muxclientLinestateInitialize(t, child_ls, child_l, true, 0);
    line_t             *parent_l  = muxclientGetParentLineForNewChild(t, child_l);
    muxclient_lstate_t *parent_ls = parent_l != NULL ? lineGetState(parent_l, t) : NULL;
    if (parent_ls == NULL || ! muxParentActive(t, parent_l) ||
        (parent_ls->parent_state->credit != NULL && ! muxCreditCanAttach(parent_ls->parent_state->credit)))
    {
        tunnelCloseFrom(t, child_l);
        return;
    }
    assert(parent_ls->connection_id < kMuxCidMax);

    mux_cid_t new_cid = parent_ls->connection_id + 1;

    child_ls->connection_id = new_cid;
    if (! muxJoinConnection(parent_ls, child_ls))
    {
        tunnelFailLine(t, child_l);
        return;
    }
    parent_ls->connection_id = new_cid;

    // The writer gate is already in place. WW orders any inherited
    // Pause behind Est, even if the producer writes from Est.
    tunnelPrevDownstreamEst(t, child_l);
    muxclientSyncChildSource(t, child_ls);
}
