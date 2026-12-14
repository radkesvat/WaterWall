#include "structure.h"

static void muxserverCreditOpen(tunnel_t *t, line_t *parent_l, mux_cid_t cid)
{
    discard muxserverOpenChild(t, parent_l, cid);
}

static void muxserverCreditClose(tunnel_t *t, line_t *child_l)
{
    muxserver_lstate_t *child = lineGetState(child_l, t);
    muxserverCloseChildKeepParent(t, child->parent->l, child->parent, child, true);
}

static void muxserverCreditActivity(tunnel_t *t, line_t *child_l)
{
    muxserver_lstate_t *child = lineGetState(child_l, t);
    if (child->child_slot_reserved)
        muxserverRefreshChildIdle(t, child);
}

mux_credit_parent_t *muxserverCreateCredit(tunnel_t *t, muxserver_lstate_t *parent)
{
    muxserver_tstate_t       *ts     = tunnelGetState(t);
    muxserver_parent_state_t *state  = parent->parent_state;
    muxserver_worker_state_t *worker = muxserverGetWorkerState(t, parent->l);
    const mux_credit_config_t config = {
        .worker           = &worker->credit,
        .output           = &state->output,
        .memory_budget    = ts->memory_budget.limit ? &ts->memory_budget : NULL,
        .stream           = state->read_stream,
        .pressure         = &state->pressure,
        .close_depth      = &worker->close_depth,
        .orientation      = kMuxChildrenTowardNext,
        .slots            = ts->max_children,
        .child_limit      = ts->child_buffer_limit,
        .resume_threshold = ts->child_buffer_resume_threshold,
        .parent_limit     = ts->parent_buffer_limit,
        .write_limit      = ts->parent_write_limit,
        .keepalive        = ts->keepalive,
        .adaptive_window  = ts->adaptive_window,
        .open             = muxserverCreditOpen,
        .close            = muxserverCreditClose,
        .loss             = muxserverHandleParentLoss,
        .activity         = muxserverCreditActivity,
    };
    return muxCreditCreate(t, parent->l, &config);
}
