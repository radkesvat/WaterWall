#pragma once

#include "structure.h"

/* Each caller owns a physical parent reference across callbacks. */
static inline muxclient_lstate_t *muxclientOutputParent(tunnel_t *t, line_t *parent_l)
{
    if (UNLIKELY(! lineCanStartWork(parent_l, t)))
        return NULL;
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    if (UNLIKELY(parent->parent_state == NULL || parent->parent_finishing))
        return NULL;
    return parent;
}

static inline bool muxclientParentActive(tunnel_t *t, line_t *parent_l)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    return muxclientOutputParent(t, parent_l) != NULL &&
           ! muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]);
}

static inline bool muxclientLocalReleaseReady(tunnel_t *t, line_t *parent_l)
{
    if (! muxclientParentActive(t, parent_l))
        return false;
    muxclient_lstate_t  *parent = lineGetState(parent_l, t);
    muxclient_tstate_t  *ts     = tunnelGetState(t);
    mux_parent_output_t *output = &parent->parent_state->output;
    return tunnelDispatchCanStartBatch(parent_l) && ! output->transport_paused &&
           output->charge <= ts->parent_write_resume_threshold;
}

static inline bool muxclientParentShouldCloseWhenIdle(muxclient_tstate_t *ts, muxclient_lstate_t *parent_ls)
{
    return parent_ls->selection_retired || muxclientCheckConnectionIsExhausted(ts, parent_ls);
}

/* Used only for a direct, already-admitted frame. The caller retains the
 * parent across this handoff and drains the selected protocol afterwards. */
static inline void muxclientWriteDirect(tunnel_t *t, line_t *parent_l, mux_parent_output_t *output, sbuf_t *buf)
{
    assert(! output->pumping && ! output->transport_paused && ! bufferqueueGetEntryCount(&output->pending));
    output->pumping = true;
    tunnelNextUpStreamPayload(t, parent_l, buf);
    muxclient_lstate_t *parent = muxclientOutputParent(t, parent_l);
    if (parent)
        parent->parent_state->output.pumping = false;
}
