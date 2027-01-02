#include "../../Internals/paired_streams.h"
#include "structure.h"

#include "loggers/network_logger.h"

/* Only the fixed header needs a gather. Skip padding in place so an
 * ordinary or pipe-backed application tail keeps its original owner. */
static bool consumeActivation(reverseclient_pair_t *pair, stream_input_t *stream)
{
    reverseclient_activation_t *activation = &pair->activation;
    if (activation->remaining == 0)
    {
        if (streamAvailable(stream) < kReverseActivationHeaderSize)
            return false;
        const uint8_t *header = streamPeek(stream, kReverseActivationHeaderSize);
        if (! header)
            return false;
        const uint32_t length = reverseActivationReadSize(header);
        if (length < kReverseActivationHeaderSize || length > kReverseActivationMaxSize)
        {
            LOGW("ReverseClient: closing reverse connection: invalid activation size "
                 "(activation_bytes=%u, minimum_bytes=%u, protocol_limit_bytes=%u)",
                 length,
                 (unsigned) kReverseActivationHeaderSize,
                 (unsigned) kReverseActivationMaxSize);
            reverseclientClosePair(pair, kReverseClientCloseInternal);
            return false;
        }
        streamConsume(stream, kReverseActivationHeaderSize);
        activation->remaining = length - kReverseActivationHeaderSize;
    }
    const size_t count = min(streamAvailable(stream), activation->remaining);
    if (count)
    {
        streamConsume(stream, count);
        activation->remaining -= (uint32_t) count;
    }
    return activation->remaining == 0;
}

static void queueNestedPayload(reverseclient_pair_t *pair, sbuf_t *buf)
{
    reverseclient_activation_t *activation = &pair->activation;
    const size_t                length     = sbufGetLength(buf);
    if (length == 0)
    {
        lineReuseBuffer(pair->transport_line, buf);
        return;
    }

    /* A callback can keep refilling the queue as it drains. Bound the entire dispatch, too. */
    if (length > kReverseClientPendingBytes - activation->reentry_bytes ||
        activation->reentry_deliveries >= kReverseClientActivationDeliveries ||
        ! bufferqueueTryPushBack(&activation->pending, &buf))
    {
        LOGW("ReverseClient: closing pair: activation reentry admission refused "
             "(admitted_bytes=%u, incoming_bytes=%zu, byte_limit=%u, admitted_buffers=%u, delivery_limit=%u, "
             "queued_charge_bytes=%zu, incoming_charge_bytes=%zu)",
             activation->reentry_bytes,
             length,
             (unsigned) kReverseClientPendingBytes,
             activation->reentry_deliveries,
             (unsigned) kReverseClientActivationDeliveries,
             bufferqueueGetCharge(&activation->pending),
             sbufGetQueueCharge(buf));
        lineReuseBuffer(pair->transport_line, buf);
        reverseclientClosePair(pair, kReverseClientCloseFailed);
        return;
    }
    activation->reentry_bytes += (uint32_t) length;
    ++activation->reentry_deliveries;
    tunnelHoldPressure(pair->t, pair->transport_line, false);
}

static void refreshPair(reverseclient_pair_t *pair)
{
    tunnel_t  *t           = pair->t;
    line_t    *destination = pair->destination_line;
    line_t    *transport   = pair->transport_line;
    const bool paused      = pairedConsumerPaused(t, destination, true);
    if (transport)
    {
        const bool returning = pairedConsumerPaused(t, transport, true);
        pairedSourcePressure(t, destination, false, returning);
        if (! pair->activation.dispatching || paused)
            pairedSourcePressure(t, transport, false, paused);
    }
    if (! paused && pair->activation.dispatching)
        reverseclientScheduleWake(pair);
}

static void replay(void *userdata)
{
    reverseclient_pair_t *pair        = userdata;
    tunnel_t             *t           = pair->t;
    line_t               *destination = pair->destination_line;
    line_t               *transport   = pair->transport_line;
    if (transport && ! tunnelDispatchAdmitCallback(transport, t))
        return;
    reverseclient_activation_t *activation = &pair->activation;
    // Pair retirement cancels this wake. A downstream Finish cannot
    // detach either member until this callback returns.
    size_t   bytes     = 0;
    unsigned remaining = 64;
    while (activation->dispatching)
    {
        if (closeDrainIsActive(&pair->drain) && closeDrainTimeRemaining(&pair->drain) == 0)
        {
            reverseclientClosePair(pair, kReverseClientCloseFailed);
            break;
        }
        if (remaining-- == 0 || bytes >= kTunnelPayloadHandoffBytes || ! tunnelDispatchCanStartBatch(destination) ||
            (transport && tunnelDispatchHasRunnableEntries(transport)))
        {
            reverseclientScheduleWake(pair);
            break;
        }
        if (tunnelPayloadPending(destination, true))
        {
            const bool waiting = tunnelNotifyDelivery(t, destination, true, false);
            discard    waiting; // Pair retirement and worker Stop own cancellation.
            break;
        }
        if (! activation->initial_payload && bufferqueueGetEntryCount(&activation->pending) == 0)
        {
            activation->dispatching = false;
            if (! transport)
                reverseclientClosePair(pair, kReverseClientCloseInternal);
            else
                refreshPair(pair);
            break;
        }
        if (pairedWaitWritable(t, destination, true))
            break;

        sbuf_t *buf;
        if (activation->initial_payload)
        {
            buf = tunnelTakeStreamPiece(destination, &activation->initial_payload);
            if (activation->initial_payload)
                bufferbudgetReservationSetBytes(&activation->initial_reservation,
                                                sbufGetLength(activation->initial_payload));
            else
                bufferbudgetReservationRelease(&activation->initial_reservation);
        }
        else
            buf = tunnelPopStreamPiece(destination, &activation->pending);
        bytes += sbufGetLength(buf);
        if (tunnelSubmitPayload(t, destination, true, buf, NULL, NULL) == kTunnelPayloadRefused)
        {
            reverseclientClosePair(pair, kReverseClientCloseFailed);
            return;
        }
    }
}

void reverseclientProgress(tunnel_t *t, line_t *line)
{
    reverseclient_pair_t *pair = ((reverseclient_lstate_t *) lineGetState(line, t))->pair;
    if (tunnelNotified(t, line, true, kNotifyPressure))
        refreshPair(pair);
    if (tunnelNotified(t, line, true, kNotifyDelivery | kNotifyWritable))
        replay(pair);
}

void reverseclientScheduleWake(reverseclient_pair_t *pair)
{
    // The pair is registered through cancellation or delivery. Stop
    // handles any refusal after the loop has closed normal admission.
    if (! tunnelWakePending(&pair->wake) &&
        ! tunnelNotifyPending(pair->t, pair->destination_line, true, kNotifyDelivery | kNotifyWritable))
    {
        const bool scheduled =
            tunnelDefer(pair->t, pair->destination_line, &pair->wake, kTunnelWakeOrdinary, replay, pair);
        discard scheduled;
    }
}

void reverseclientReceiveActivation(reverseclient_pair_t *pair, input_t *input)
{
    if (pair->activation.dispatching)
    {
        queueNestedPayload(pair, inputTake(input));
        return;
    }

    assert(pair->idle_handle != NULL);
    if (! pair->handshake_submitted || reverseclientHandshakeQueued(pair))
    {
        const bool has_input = inputLength(input) != 0;
        inputDrop(input);
        if (has_input)
            reverseclientClosePair(pair, kReverseClientCloseInternal);
        return;
    }

    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    if (! consumeActivation(pair, stream))
        return;

    /* Only the final arrival can contain bytes past the prefix. Reserve
     * that application tail directly so a fitting first handoff keeps the
     * same allocation, including in Debug. The destination can still owe
     * the bytes after the transport retires. */
    reverseclient_activation_t *activation = &pair->activation;
    bufferbudgetInit(
        &activation->budget,
        (buffer_budget_cost_t) {.bytes = kReverseClientPendingBytes, .charge = kReverseClientPendingCharge});
    if (inputHasItem(input))
    {
        sbuf_t *buf = inputTake(input);
        assert(! inputHasItem(input));
        if (! bufferbudgetTryReserve(&activation->budget, buf, &activation->initial_reservation))
        {
            lineReuseBuffer(pair->transport_line, buf);
            reverseclientClosePair(pair, kReverseClientCloseFailed);
            return;
        }
        activation->initial_payload = buf;
    }

    bufferqueueInitEmpty(&activation->pending);
    bufferqueueAttachBudget(&activation->pending, &activation->budget);
    activation->dispatching = true;
    reverseclientActivate(pair);
    refreshPair(pair);
}
