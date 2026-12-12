#include "structure.h"

#include "loggers/network_logger.h"

void muxclientTunnelUpStreamInit(tunnel_t *t, line_t *child_l)
{
    address_context_t *destination = lineGetDestinationAddressContext(child_l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelPrevDownStreamFinish(t, child_l);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    muxclient_lstate_t *child_ls = lineGetState(child_l, t);
    // Selection can close/refill a parent and re-enter the source. Publish the
    // borrowed child's state before those callbacks, even before it has a CID.
    muxclientLinestateInitialize(t, child_ls, child_l, true, 0);
    lineRef(child_l);
    line_t             *parent_l = muxclientGetParentLineForNewChild(t, child_l);
    if (! lineIsAlive(child_l) || child_ls->l == NULL)
    {
        lineUnref(child_l);
        return;
    }
    muxclient_lstate_t *parent_ls = parent_l != NULL ? lineGetState(parent_l, t) : NULL;
    // A synchronous handshake can admit another child during parent creation.
    if (parent_ls == NULL ||
        (parent_ls->parent_state->credit != NULL && ! muxCreditCanAttach(parent_ls->parent_state->credit)))
    {
        muxclientLinestateDestroy(child_ls);
        tunnelPrevDownStreamFinish(t, child_l);
        lineUnref(child_l);
        return;
    }
    assert(parent_ls->connection_id < kMuxCidMax);

    mux_cid_t new_cid = parent_ls->connection_id + 1;

    child_ls->connection_id = new_cid;
    muxclientJoinConnection(parent_ls, child_ls);
    parent_ls->connection_id = new_cid;

    child_ls->child_flow.source_starting = true;
    lineRef(parent_l);
    // A Pause received during selection must be visible to a synchronous
    // reply to the first DATA sent by the Est callback.
    if (child_ls->paused && parent_ls->parent_state->credit != NULL)
        muxCreditSetPaused(parent_ls->parent_state->credit, new_cid, true);
    if (lineIsAlive(parent_l) && lineIsAlive(child_l) && child_ls->parent == parent_ls)
        tunnelPrevDownStreamEst(t, child_l);
    if (lineIsAlive(child_l))
        muxclientChildSourceStarted(t, child_l);
    lineUnref(child_l);
    lineUnref(parent_l);
}
