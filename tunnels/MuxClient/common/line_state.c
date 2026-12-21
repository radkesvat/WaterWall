#include "MuxClient/parent.h"

#include "loggers/network_logger.h"

static void muxclientCloseFromProtocol(tunnel_t *t, line_t *child_l)
{
    muxclient_lstate_t *child  = lineGetState(child_l, t);
    muxclient_lstate_t *parent = child->parent;
    muxclientCloseChildKeepParent(t, tunnelGetState(t), parent->l, parent, child, true);
}

static void muxclientPeerPong(tunnel_t *t, line_t *parent_l, mux_cid_t token)
{
    muxclient_lstate_t       *parent = lineGetState(parent_l, t);
    muxclient_parent_state_t *state  = parent->parent_state;
    if (state->awaiting_pong && state->ping_token == token)
    {
        state->peer_keepalive = true;
        muxclientAcknowledgePong(state);
    }
}

static void muxclientCheckIdle(tunnel_t *t, line_t *parent_l)
{
    muxclient_tstate_t *ts     = tunnelGetState(t);
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    if (parent->children_count == 0 && muxclientParentShouldCloseWhenIdle(ts, parent))
        muxclientCloseIdleExhaustedParentLine(t, ts, lineGetWID(parent_l), parent_l, parent);
}

static const mux_role_t muxclientRole = {
    .orientation = kMuxChildrenTowardPrev,
    .defer       = muxclientDeferChild,
    .sync        = muxclientSyncChildSource,
    .loss        = muxclientHandleParentLoss,
    .close       = muxclientCloseFromProtocol,
    .defer_input = muxclientDeferOpenChildInput,
    .peer_close  = muxclientAdvancePeerClose,
    .idle        = muxclientCheckIdle,
    .pong        = muxclientPeerPong,
};

void muxclientLinestateInitialize(tunnel_t *t, muxclient_lstate_t *ls, line_t *l, bool is_child,
                                  mux_cid_t connection_id)
{
    muxclient_tstate_t       *ts     = tunnelGetState(t);
    muxclient_worker_state_t *worker = &ts->worker_states[lineGetWID(l)];
    *ls                              = (mux_line_t) {.t                    = t,
                                                     .l                    = l,
                                                     .role                 = &muxclientRole,
                                                     .connection_id        = connection_id,
                                                     .is_child             = is_child,
                                                     .open_frame_submitted = ! is_child};
    muxInitLine(ls,
                &ts->limits,
                &ts->memory_budget,
                &worker->deferred_closes,
                ts->flow_control == kMuxCredit,
                ts->log_main_line_stats ? &worker->pressure_generation : NULL);
    if (is_child)
        return;
    ls->creation_epoch = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l)));
    if (ts->flow_control == kMuxCredit)
        muxInitCredit(ls,
                      &worker->credit,
                      &ts->memory_budget,
                      &ls->parent_state->child_close_depth,
                      ts->keepalive,
                      ts->adaptive_window);
}

void muxclientLinestateDestroy(muxclient_lstate_t *ls)
{
    muxclient_tstate_t *ts = tunnelGetState(ls->t);
    muxCancelWait(&ls->startup);
    if (ls->parent_state)
    {
        assert(! ls->parent_state->ping_item && ! ls->parent_state->pong_deadline_item);
        if (UNLIKELY(ls->parent_state->owned))
        {
            LOGF("MuxClient: destroying a published owned parent");
            abortProgramNow(1);
        }
    }
    muxDestroyLine(ls, &ts->memory_budget);
}
