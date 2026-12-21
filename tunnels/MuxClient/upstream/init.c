#include "structure.h"

#include "loggers/network_logger.h"

void muxclientTunnelUpstreamInit(tunnel_t *t, line_t *child_l)
{
    address_context_t *destination = lineGetDestinationAddressContext(child_l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, child_l, NULL);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    muxclient_lstate_t *child_ls = lineGetState(child_l, t);
    // The Init frame protects this borrowed child. Publish its state before
    // parent selection can submit companion calls, even before it has a CID.
    muxclientLinestateInitialize(t, child_ls, child_l, true, 0);
    line_t             *parent_l  = muxclientGetParentLineForNewChild(t, child_l);
    muxclient_lstate_t *parent_ls = parent_l != NULL ? lineGetState(parent_l, t) : NULL;
    if (parent_ls == NULL || ! lineCanStartWork(parent_l, t) ||
        (parent_ls->parent_state->credit != NULL && ! muxCreditCanAttach(parent_ls->parent_state->credit)))
    {
        tunnelCloseFrom(t, child_l, muxclientReleaseChild);
        return;
    }
    assert(parent_ls->connection_id < kMuxCidMax);

    mux_cid_t new_cid = parent_ls->connection_id + 1;

    child_ls->connection_id = new_cid;
    muxJoinConnection(parent_ls, child_ls);
    parent_ls->connection_id = new_cid;

    child_ls->child_flow.source_starting = true;
    // Est reverses direction. The child's first Pause or write must wait for Init to return.
    tunnelPrevDownstreamEst(t, child_l);
    if (parent_ls->parent_state->credit != NULL)
    {
        // Credit startup independently gates staging before negotiation.
        muxclientChildSourceStarted(child_ls);
        return;
    }
    /* Register before the source chooses its first read. Est can publish
     * Data on this child and Resume on the carrier in the same turn. */
    child_ls->startup = memoryAllocateZero(sizeof(*child_ls->startup));
    if (! tunnelAfterLinkedFeedback(child_l, parent_l, child_ls->startup, muxclientChildSourceStarted, child_ls))
        muxCancelWait(&child_ls->startup); // Quiescence leaves production held until owner drain.
}
