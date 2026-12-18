#pragma once

#include "structure.h"

/* Each caller owns a physical parent reference across callbacks. */
static inline muxserver_lstate_t *muxserverOutputParent(tunnel_t *t, line_t *parent_l)
{
    if (UNLIKELY(! lineCanStartWork(parent_l, t)))
        return NULL;
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    if (UNLIKELY(parent->parent_state == NULL || parent->parent_finishing))
        return NULL;
    return parent;
}

static inline bool muxserverParentActive(tunnel_t *t, line_t *parent_l)
{
    muxserver_tstate_t *ts = tunnelGetState(t);
    return muxserverOutputParent(t, parent_l) != NULL &&
           ! muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]);
}

static inline bool muxserverLocalReleaseReady(tunnel_t *t, line_t *parent_l)
{
    if (! muxserverParentActive(t, parent_l))
        return false;
    muxserver_lstate_t  *parent = lineGetState(parent_l, t);
    muxserver_tstate_t  *ts     = tunnelGetState(t);
    mux_parent_output_t *output = &parent->parent_state->output;
    return tunnelDispatchCanStartBatch(parent_l) && ! output->transport_paused &&
           output->charge <= ts->parent_write_resume_threshold;
}
