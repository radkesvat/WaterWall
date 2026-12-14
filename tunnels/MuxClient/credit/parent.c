#include "MuxClient/parent.h"

static void muxclientCreditClose(tunnel_t *t, line_t *child_l)
{
    muxclient_lstate_t *child  = lineGetState(child_l, t);
    muxclient_lstate_t *parent = child->parent;
    muxclientCloseChildKeepParent(t, tunnelGetState(t), parent->l, parent, child, true);
}

static void muxclientCreditPong(tunnel_t *t, line_t *parent_l, mux_cid_t token)
{
    muxclient_lstate_t       *parent = lineGetState(parent_l, t);
    muxclient_parent_state_t *state  = parent->parent_state;
    if (state->awaiting_pong && state->ping_token == token)
    {
        state->peer_keepalive = true;
        muxclientAcknowledgePong(state);
    }
}

static void muxclientCreditIdle(tunnel_t *t, line_t *parent_l)
{
    muxclient_tstate_t *ts     = tunnelGetState(t);
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    if (parent->children_count == 0 && muxclientParentShouldCloseWhenIdle(ts, parent))
        muxclientCloseIdleExhaustedParentLine(t, ts, lineGetWID(parent_l), parent_l, parent);
}

mux_credit_parent_t *muxclientCreateCredit(tunnel_t *t, muxclient_lstate_t *parent)
{
    muxclient_tstate_t       *ts     = tunnelGetState(t);
    muxclient_parent_state_t *state  = parent->parent_state;
    const mux_credit_config_t config = {
        .worker           = &ts->worker_states[lineGetWID(parent->l)].credit,
        .output           = &state->output,
        .memory_budget    = ts->memory_budget.limit ? &ts->memory_budget : NULL,
        .stream           = state->read_stream,
        .pressure         = &state->pressure,
        .close_depth      = &state->child_close_depth,
        .orientation      = kMuxChildrenTowardPrev,
        .slots            = ts->max_children,
        .child_limit      = ts->child_buffer_limit,
        .resume_threshold = ts->child_buffer_resume_threshold,
        .parent_limit     = ts->parent_buffer_limit,
        .write_limit      = ts->parent_write_limit,
        .keepalive        = ts->keepalive,
        .adaptive_window  = ts->adaptive_window,
        .close            = muxclientCreditClose,
        .loss             = muxclientHandleParentLoss,
        .pong             = muxclientCreditPong,
        .idle             = muxclientCreditIdle,
    };
    return muxCreditCreate(t, parent->l, &config);
}
