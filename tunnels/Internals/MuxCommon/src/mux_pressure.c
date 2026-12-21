#include "MuxCommon/mux_pressure.h"

#include "loggers/network_logger.h"

static void observe(mux_pressure_queue_t *peak, const buffer_queue_t *queue)
{
    peak->bytes  = max(peak->bytes, bufferqueueGetLength(queue));
    peak->charge = max(peak->charge, bufferqueueGetCharge(queue));
    peak->items  = max(peak->items, bufferqueueGetEntryCount(queue));
}

void muxPressureQueue(mux_pressure_t *p, mux_pressure_child_t *child, const buffer_queue_t *queue)
{
    if (! p || ! p->output || ! queue)
        return;
    observe(&child->peak, queue);
    observe(&p->peak_child, queue);
}

void muxPressureOutput(mux_pressure_t *p)
{
    if (p && p->output)
        observe(&p->peak_output, &p->output->pending);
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
                      const buffer_queue_t *queue, const mux_parent_output_t *output)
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
         queue ? bufferqueueGetLength(queue) : 0,
         queue ? bufferqueueGetCharge(queue) : 0,
         queue ? bufferqueueGetEntryCount(queue) : 0,
         child->peak.bytes,
         child->peak.charge,
         child->peak.items,
         bufferqueueGetLength(&output->pending),
         bufferqueueGetCharge(&output->pending),
         bufferqueueGetEntryCount(&output->pending),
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
         bufferqueueGetLength(&p->output->pending),
         bufferqueueGetCharge(&p->output->pending),
         bufferqueueGetEntryCount(&p->output->pending),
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

void muxPressureStats(const mux_pressure_t *p)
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
