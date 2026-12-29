#include "HttpCommon/h2_data.h"

#include "HttpCommon/buffers.h"
#include "HttpCommon/output.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

/* WW can settle a queued piece after HTTP has retired. The slot detaches
 * this record at cleanup. Its final settlement then releases it. */
typedef struct h2_handoff_s
{
    h2_output_t *output;
    size_t       pending;
    bool         submitting, failed;
} h2_handoff_t;

void h2OutputInit(h2_output_t *output, tunnel_t *owner, line_t *wire, bool upstream)
{
    *output = (h2_output_t) {.owner = owner, .wire = wire, .upstream = upstream};
}

void h2OutputDetachSource(h2_output_t *output)
{
    tunnelCancelNotify(output->owner, output->wire, output->upstream, kNotifyPressure);
}

void h2OutputDestroy(h2_output_t *output)
{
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

static bool waitForWire(h2_output_t *output)
{
    output->waiting = true;
    return drainCanceled(output) || tunnelRequestTurn(output->owner, output->wire, output->upstream, true);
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
    if (! handoff->submitting && ! handoff->failed && handoff->pending == 0 && ! waitForWire(output))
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

bool h2OutputCheck(h2_output_t *output, size_t written, unsigned spans)
{
    if (output->handoff != NULL && output->handoff->failed)
        return false;
    if (output->waiting)
        return true;
    /* The wire owns the writer wake even if the body belongs to a
     * separate application line. Span settlement has its own callback. */
    const tunnel_progress_t progress = tunnelWriteDrain(output->owner, output->wire, output->upstream);
    if (progress != kTunnelFlowProceed)
    {
        output->waiting = true;
        if (progress == kTunnelFlowStopped)
            return tunnelOutputSealed(output->owner, output->wire, output->upstream);
        return true;
    }
    if (httpOutputAtLimit(written, spans))
        return waitForWire(output);
    return true;
}

bool h2OutputDelivered(const h2_output_t *output)
{
    const h2_handoff_t *handoff = output->handoff;
    return handoff && ! handoff->submitting && ! handoff->failed && ! handoff->pending;
}

bool h2OutputUpdateSource(h2_output_t *output, h2_data_queue_t *data, line_t *source)
{
    if (! source)
        return true;
    tunnel_t  *t  = output->owner;
    const bool up = output->upstream;
    if (h2DataShouldPauseSource(data))
        output->data_hold = true;
    else if (h2DataCanReleaseSource(data, output))
        output->data_hold = false;

    const bool lost = tunnelOutputSealed(t, output->wire, up);
    if (lost)
    {
        output->waiting = false;
        if (tunnelInputHeld(t, source, up))
            tunnelDiscardInput(t, source, up);
    }
    else if (source != output->wire && tunnelOutputOpen(t, output->wire, up))
    {
        /* Resample on every writer pass. A pass can apply a new level
         * before the previous pressure notification has run. */
        if (! tunnelNotifyPressure(t, output->wire, up, false))
            return false;
    }

    if (! lost && (output->data_hold || tunnelRetryPending(t, output->wire, up) ||
                   (source != output->wire && tunnelConsumerPaused(t, output->wire, up))))
        tunnelHoldInput(t, source, up);
    else
        tunnelReleaseInput(t, source, up);
    return true;
}
