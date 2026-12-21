#pragma once

#include "structure.h"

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
    muxHandoff(t, parent_l, true, buf);
    muxclient_lstate_t *parent = muxOutputParent(t, parent_l);
    if (parent)
        parent->parent_state->output.pumping = false;
}
