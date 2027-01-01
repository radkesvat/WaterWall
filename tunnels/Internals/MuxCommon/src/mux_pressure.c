#include "MuxCommon/mux_line.h"

#include "loggers/network_logger.h"

static void observe(mux_pressure_queue_t *peak, mux_pressure_queue_t sample)
{
    peak->bytes  = max(peak->bytes, sample.bytes);
    peak->charge = max(peak->charge, sample.charge);
    peak->items  = max(peak->items, sample.items);
}

void muxPressureSample(mux_pressure_t *p, mux_pressure_child_t *child, mux_pressure_queue_t sample)
{
    if (! p || ! p->output)
        return;
    observe(&child->peak, sample);
    observe(&p->peak_child, sample);
}

void muxPressureOutput(mux_pressure_t *p)
{
    if (p && p->output)
        observe(&p->peak_output, muxPressureDirection(p->output->carrier, p->output->upstream));
}

void muxPressureFeedback(mux_pressure_t *p, bool added)
{
    if (! p || ! p->output)
        return;
    if (added)
    {
        ++p->pending_controls;
        p->peak_controls = max(p->peak_controls, p->pending_controls);
    }
    else if (p->pending_controls)
        --p->pending_controls;
}

void muxPressureStage(mux_pressure_t *p, const buffer_budget_t *staging, size_t canceled_bytes)
{
    if (! p || ! p->output)
        return;
    const buffer_budget_cost_t used = bufferbudgetGetUsage(staging);
    p->staging                      = staging;
    p->peak_stage.charge            = max(p->peak_stage.charge, used.charge);
    p->peak_stage.bytes             = max(p->peak_stage.bytes, used.bytes);
    p->canceled_bytes += canceled_bytes;
}

/* Integrate the number of waiting children over time. Each sample includes
 * active waits without walking the session table or arming another timer. */
static uint64_t blockedTime(const mux_pressure_t *p, uint64_t now)
{
    return p->blocked_us + (now > p->last_change_us ? now - p->last_change_us : 0) * p->blocked;
}

void muxPressureBlocked(mux_pressure_t *p, mux_pressure_child_t *child, bool blocked)
{
    if (! p || ! p->output || child->credit_blocked == blocked)
        return;
    const uint64_t now    = getHRTimeUs();
    p->blocked_us         = blockedTime(p, now);
    p->last_change_us     = now;
    child->credit_blocked = blocked;
    if (blocked)
        ++p->blocked;
    else
        --p->blocked;
}

void muxPressureRequest(mux_pressure_t *p, mux_pressure_child_t *child, uint64_t decoded, bool paused)
{
    if (! p || ! p->output)
        return;
    if (! paused)
        child->request_us = 0;
    else if (! child->request_us)
    {
        child->request_us     = getHRTimeUs();
        child->request_offset = decoded;
    }
}

void muxPressureLocal(mux_pressure_t *p, mux_pressure_child_t *child, mux_cid_t cid, uint8_t flag, uint64_t decoded,
                      mux_pressure_queue_t queue, const mux_parent_output_t *output)
{
    if (! p || ! p->output)
        return;

    const bool pause = flag == kMuxFlagFlowPause;
    if (pause)
    {
        ++child->local_ordinal;
        ++p->requested;
    }
    if (! output)
        output = p->output;
    const bool captured = pause && child->request_us;
    LOGD("Mux pressure event=%s wid=%u generation=%llu cid=%u direction=%s ordinal=%llu serial=%llu "
         "offset=%llu us=%llu bytes=%zu charge=%zu items=%zu peak-bytes=%zu peak-charge=%zu peak-items=%zu "
         "fifo-bytes=%zu fifo-charge=%zu fifo-items=%zu pending-controls=%zu",
         pause ? "pause" : "resume",
         (unsigned) p->wid,
         (unsigned long long) p->generation,
         cid,
         p->client ? "download" : "upload",
         (unsigned long long) child->local_ordinal,
         (unsigned long long) p->requested,
         (unsigned long long) (captured ? child->request_offset : decoded),
         captured ? (unsigned long long) child->request_us : getHRTimeUs(),
         queue.bytes,
         queue.charge,
         queue.items,
         child->peak.bytes,
         child->peak.charge,
         child->peak.items,
         muxOutputBytes(output),
         muxOutputCharge(output),
         muxOutputCount(output),
         p->pending_controls);
    child->request_us = 0;
    if (! pause)
        child->peak = (mux_pressure_queue_t) {0};
}

void muxPressurePeer(mux_pressure_t *p, mux_pressure_child_t *child, mux_cid_t cid, uint8_t flag, uint64_t committed)
{
    if (! p || ! p->output)
        return;
    const bool pause = flag == kMuxFlagFlowPause;
    if (pause)
        ++child->peer_ordinal;
    LOGD("Mux pressure event=%s wid=%u generation=%llu cid=%u direction=%s ordinal=%llu offset=%llu "
         "fifo-bytes=%zu fifo-charge=%zu fifo-items=%zu pending-controls=%zu",
         pause ? "peer-pause" : "peer-resume",
         (unsigned) p->wid,
         (unsigned long long) p->generation,
         cid,
         p->client ? "upload" : "download",
         (unsigned long long) child->peer_ordinal,
         (unsigned long long) committed,
         muxOutputBytes(p->output),
         muxOutputCharge(p->output),
         muxOutputCount(p->output),
         p->pending_controls);
}

void muxPressureHandoff(mux_pressure_t *p, mux_cid_t cid)
{
    if (! p || ! p->output)
        return;
    ++p->handed;
    LOGD("Mux pressure event=handoff wid=%u generation=%llu cid=%u direction=%s serial=%llu us=%llu",
         (unsigned) p->wid,
         (unsigned long long) p->generation,
         cid,
         p->client ? "download" : "upload",
         (unsigned long long) p->handed,
         getHRTimeUs());
}

static void logPressureStats(const mux_pressure_t *p)
{
    if (! p->output)
        return;
    const buffer_budget_cost_t staged = p->staging ? bufferbudgetGetUsage(p->staging) : (buffer_budget_cost_t) {0};
    LOGI("%s: pressure stats wid=%u generation=%llu peak-child-bytes=%zu peak-child-charge=%zu peak-child-items=%zu "
         "peak-fifo-bytes=%zu peak-fifo-charge=%zu peak-fifo-items=%zu pending-controls=%zu peak-controls=%zu "
         "pauses=%llu handoffs=%llu staged-bytes=%zu staged-charge=%zu peak-staged-bytes=%zu peak-staged-charge=%zu "
         "canceled-bytes=%llu largest-commit=%zu credit-blocked=%u credit-blocked-us=%llu peak-window-bytes=%u",
         p->client ? "MuxClient" : "MuxServer",
         (unsigned) p->wid,
         (unsigned long long) p->generation,
         p->peak_child.bytes,
         p->peak_child.charge,
         p->peak_child.items,
         p->peak_output.bytes,
         p->peak_output.charge,
         p->peak_output.items,
         p->pending_controls,
         p->peak_controls,
         (unsigned long long) p->requested,
         (unsigned long long) p->handed,
         staged.bytes,
         staged.charge,
         p->peak_stage.bytes,
         p->peak_stage.charge,
         (unsigned long long) p->canceled_bytes,
         p->largest_commit,
         p->blocked,
         (unsigned long long) blockedTime(p, getHRTimeUs()),
         p->peak_window);
}

void muxLogParentStats(mux_line_t *parent, uint8_t flow_control, uint8_t selector_source, bool adaptive_window)
{
    assert(! parent->is_child);
    mux_parent_state_t *state             = parent->parent_state;
    const bool          upstream          = muxToCarrierUpstream(parent);
    uint32_t            child_read_paused = 0, child_write_paused = 0;
    uint32_t            parent_write_paused = 0, peer_flow_paused = 0;
    for (mux_line_t *child = parent->child_next; child; child = child->child_next)
    {
        if (muxChildSourcePaused(&child->child_flow, true) || tunnelInputAwaitingResume(child->t, child->l, upstream))
            ++child_read_paused;
        if (tunnelConsumerPaused(child->t, child->l, ! upstream))
            ++child_write_paused;
        if (child->child_flow.parent_write_paused)
            ++parent_write_paused;
        if (child->child_flow.peer_flow_paused)
            ++peer_flow_paused;
    }

    const mux_parent_output_t *output   = &state->output;
    const uint32_t             children = muxChildCount(parent);
    const wid_t                wid      = lineGetWID(parent->l);
    const uint64_t             now_us   = wloopNowLoopRunTime(getWorkerLoop(wid));
    LOGI("%s: main line stats wid=%u children-count=%u wire-session-count=%u children-close-pending=%zu "
         "childs-read-paused=%u childs-write-paused=%u "
         "parent-child-queue-charge=%zu parent-input-queue-charge=%zu "
         "parent-output-queued-bytes=%zu parent-output-queue-charge=%zu parent-output-queue-items=%zu "
         "parent-transport-paused=%s parent-sources-throttled=%s "
         "children-parent-write-paused=%u children-peer-flow-paused=%u "
         "parent-output-throttle-ms=%llu parent-output-last-throttle-ms=%llu "
         "parent-write-buffer-pause-threshold=%u parent-write-buffer-resume-threshold=%u parent-write-buffer-limit=%u "
         "flow-control=%s wire-version=%u selector-source=%s adaptive-window=%s node=%s",
         upstream ? "MuxClient" : "MuxServer",
         (unsigned int) wid,
         children,
         state->credit ? muxCreditCount(state->credit) : children,
         state->credit ? muxCreditClosingCount(state->credit) : muxReactiveClosingCount(state->receive),
         child_read_paused,
         child_write_paused,
         muxChildQueueUsage(state).charge,
         state->credit ? muxCreditAssemblyCharge(state->credit) : state->assembly_charge,
         (size_t) muxOutputBytes(output),
         muxOutputCharge(output),
         (size_t) muxOutputCount(output),
         boolToYesNo(tunnelConsumerPaused(parent->t, parent->l, upstream)),
         boolToYesNo(output->sources_throttled),
         parent_write_paused,
         peer_flow_paused,
         (unsigned long long) muxParentOutputThrottleMS(output, now_us),
         (unsigned long long) (output->last_throttle_us / 1000),
         state->limits->parent_write_pause_threshold,
         state->limits->parent_write_resume_threshold,
         state->limits->parent_write_limit,
         muxFlowControlName(flow_control),
         (unsigned) flow_control,
         muxSelectorSourceName(selector_source),
         boolToYesNo(adaptive_window),
         muxNodeLabel(tunnelGetNode(parent->t)));
    logPressureStats(&state->pressure);
}
