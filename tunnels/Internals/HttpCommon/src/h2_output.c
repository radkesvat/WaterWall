#include "HttpCommon/h2_data.h"

#include "HttpCommon/buffers.h"
#include "HttpCommon/output.h"
#include "tunnel_dispatch.h"
#include "tunnel_pressure.h"

/* WW can settle a queued piece after HTTP has retired. The slot detaches
 * this record at cleanup. Its final settlement then releases it. */
typedef struct h2_handoff_s
{
    h2_output_t *output;
    size_t       pending;
    bool         submitting, failed;
} h2_handoff_t;

void h2OutputInit(h2_output_t *output, tunnel_t *owner, line_t *wire, bool upstream, TunnelFeedbackFn resume,
                  void *userdata)
{
    *output =
        (h2_output_t) {.owner = owner, .wire = wire, .upstream = upstream, .resume = resume, .userdata = userdata};
}

void h2OutputDetachSource(h2_output_t *output)
{
    tunnelCancelFeedback(&output->release);
    output->source = NULL;
}

void h2OutputDestroy(h2_output_t *output)
{
    tunnelCancelFeedback(&output->wake);
    h2OutputDetachSource(output);
    h2_handoff_t *handoff = output->handoff;
    if (handoff != NULL)
    {
        handoff->output = NULL;
        if (handoff->pending == 0 && ! handoff->submitting)
            memoryFree(handoff);
    }
}

/* A peer can retire before or during its WebSocket Close reply. Once
 * both edges seal, WW retires this writer. The application or service
 * may still be flushing a write it already accepted on the same line. */
static bool drainCanceled(const h2_output_t *output)
{
    return tunnelOutputSealed(output->owner, output->wire, true) &&
           tunnelOutputSealed(output->owner, output->wire, false);
}

static bool waitForWire(h2_output_t *output, tunnel_decision_kind_t kind)
{
    output->waiting = true;
    if (tunnelFeedbackPending(&output->wake) || drainCanceled(output))
        return true;
    return tunnelDecide(
        output->owner, output->wire, output->upstream, kind, true, &output->wake, output->resume, output->userdata);
}

static delivery_result_t acceptPiece(void *context)
{
    discard context;
    return kDeliveryAccept;
}

static void settlePiece(void *context, bool delivered)
{
    h2_handoff_t *handoff = context;
    assert(handoff->pending > 0);
    --handoff->pending;
    h2_output_t *output = handoff->output;
    if (output == NULL)
    {
        if (handoff->pending == 0 && ! handoff->submitting)
            memoryFree(handoff);
        return;
    }
    if (! delivered)
    {
        handoff->failed = true;
        if (! drainCanceled(output))
            tunnelFailLine(output->owner, output->wire);
        return;
    }
    /* A temporary zero during a multi-buffer send is not a completion.
     * Settlement only schedules work. It never reenters nghttp2. */
    if (! handoff->submitting && ! handoff->failed && handoff->pending == 0 &&
        ! waitForWire(output, kTunnelDecisionPressure))
        tunnelFailLine(output->owner, output->wire);
}

static h2_handoff_t *beginSpan(h2_output_t *output)
{
    if (output->handoff == NULL)
    {
        output->handoff         = memoryAllocateZero(sizeof(h2_handoff_t));
        output->handoff->output = output;
    }
    h2_handoff_t *handoff = output->handoff;
    assert(! handoff->submitting && handoff->pending == 0);
    handoff->submitting = true;
    return handoff;
}

static bool submitPiece(h2_handoff_t *handoff, sbuf_t *buf)
{
    h2_output_t                    *output   = handoff->output;
    const tunnel_payload_delivery_t delivery = {.context = handoff, .commit = acceptPiece, .settle = settlePiece};
    ++handoff->pending;
    return tunnelSubmitPayload(output->owner, output->wire, output->upstream, buf, NULL, &delivery) !=
               kTunnelPayloadRefused &&
           handoff->output != NULL;
}

static bool endSpan(h2_handoff_t *handoff)
{
    handoff->submitting = false;
    if (handoff->output == NULL)
    {
        if (handoff->pending == 0)
            memoryFree(handoff);
        return false;
    }
    if (handoff->pending != 0)
        handoff->output->waiting = true;
    return ! handoff->failed;
}

bool h2OutputSendBuffer(h2_output_t *output, sbuf_t *buf)
{
    h2_handoff_t *handoff   = beginSpan(output);
    const bool    submitted = submitPiece(handoff, buf);
    return endSpan(handoff) && submitted;
}

bool h2OutputSend(h2_output_t *output, const uint8_t *bytes, size_t length)
{
    buffer_pool_t *pool      = lineGetBufferPool(output->wire);
    const size_t   max_piece = bufferpoolGetLargeBufferSize(pool);
    if (max_piece == 0)
        return false;
    h2_handoff_t *handoff = beginSpan(output);
    while (length != 0)
    {
        const size_t size  = min(max_piece, length);
        sbuf_t      *piece = httpDataBuffer(pool, size);
        sbufAppendBytesInPlace(piece, bytes, size);
        if (! submitPiece(handoff, piece))
            break;
        bytes += size;
        length -= size;
    }
    return endSpan(handoff) && length == 0;
}

bool h2OutputCheck(h2_output_t *output, bool paused, size_t written, unsigned spans)
{
    if (output->handoff != NULL && output->handoff->failed)
        return false;
    if (output->waiting)
        return true;
    if (paused)
    {
        output->waiting = true; // Transport Resume owns the next attempt.
        return true;
    }
    if (tunnelNeighborPayloadBlocked(output->owner, output->wire, output->upstream))
    {
        output->transport_hold = true;
        return waitForWire(output, kTunnelDecisionWritable);
    }
    if (tunnelPressurePending(output->owner, output->wire, output->upstream))
        return waitForWire(output, kTunnelDecisionPressure);
    if (httpOutputAtLimit(written, spans))
        return waitForWire(output, kTunnelDecisionReady);
    return true;
}

bool h2OutputDelivered(const h2_output_t *output)
{
    const h2_handoff_t *handoff = output->handoff;
    return handoff && ! handoff->submitting && ! handoff->failed && ! handoff->pending;
}

bool h2OutputResume(h2_output_t *output)
{
    if (! output->waiting || (output->handoff != NULL && output->handoff->pending))
        return true;
    return waitForWire(output, kTunnelDecisionPressure);
}

static void signalSource(h2_output_t *output, bool pause)
{
    output->pause_sent = pause;
    if (output->upstream)
        tunnelPrevDownstreamPressure(output->owner, output->source, pause);
    else
        tunnelNextUpstreamPressure(output->owner, output->source, pause);
}

static void releaseSource(void *userdata)
{
    h2_output_t *output = userdata;
    tunnel_t    *t      = output->owner;
    line_t      *source = output->source;
    const bool   up     = output->upstream;
    if (! output->pause_sent || output->source_blocked || ! tunnelCanSend(t, source, ! up))
        return;

    /* The last replay can itself produce DATA or a late transport Pause.
     * Recheck both predicates even if a different condition woke us. */
    if (tunnelReceiverPayloadPending(t, source, up))
    {
        if (! tunnelDecide(t, source, up, kTunnelDecisionInputDrained, false, &output->release, releaseSource, output))
            tunnelFailLine(t, source);
    }
    else if (tunnelPressurePending(t, output->wire, up))
    {
        if (! tunnelDecide(
                t, output->wire, up, kTunnelDecisionPressure, false, &output->release, releaseSource, output))
            tunnelFailLine(t, output->wire);
    }
    else if (! output->waiting)
        signalSource(output, false);
}

bool h2OutputUpdateSource(h2_output_t *output, h2_data_queue_t *data, line_t *source, bool paused)
{
    if (! source)
        return true;
    tunnel_t  *t   = output->owner;
    const bool up  = output->upstream;
    output->source = source;
    if (h2DataShouldPauseSource(data))
        output->data_hold = true;
    else if (h2DataCanReleaseSource(data, output))
        output->data_hold = false;
    if (paused)
        output->transport_hold = true;
    else if (! output->waiting)
        output->transport_hold = false;

    const bool blocked = output->transport_hold || output->data_hold;
    if (blocked != output->source_blocked)
    {
        output->source_blocked = blocked;
        if (up)
        {
            if (blocked)
                tunnelBlockUpstreamPayload(t, source);
            else
                tunnelUnblockUpstreamPayload(t, source);
        }
        else if (blocked)
            tunnelBlockDownstreamPayload(t, source);
        else
            tunnelUnblockDownstreamPayload(t, source);
    }

    /* Even a sealed source can have an earlier input parked here. Only
     * outward notifications depend on the return edge being open. */
    if (tunnelCanSend(t, source, ! up))
    {
        if (blocked && ! output->pause_sent)
            signalSource(output, true);
        else if (! blocked && output->pause_sent && ! output->waiting && ! tunnelFeedbackPending(&output->release))
            return tunnelDecide(
                t, source, up, kTunnelDecisionInputDrained, false, &output->release, releaseSource, output);
    }
    return true;
}
