#include "structure.h"
#include "tunnel_dispatch.h"
#include "tunnel_stream.h"

#include "loggers/network_logger.h"

typedef enum reverseclient_activation_result_e
{
    kReverseActivationIncomplete,
    kReverseActivationInvalid,
    kReverseActivationComplete
} reverseclient_activation_result_t;

/* Consume only the wire prefix. The caller retains the buffer and any application tail. */
static reverseclient_activation_result_t consumeActivation(reverseclient_activation_t *activation, sbuf_t *buf)
{
    if (activation->header_length < kReverseActivationHeaderSize)
    {
        const size_t needed = kReverseActivationHeaderSize - activation->header_length;
        const size_t count  = min(sbufGetLength(buf), needed);
        sbufReadRangeToMemory(buf, activation->header + activation->header_length, count);
        activation->header_length += (uint8_t) count;
        if (activation->header_length < kReverseActivationHeaderSize)
        {
            return kReverseActivationIncomplete;
        }

        const uint32_t length = reverseActivationReadSize(activation->header);
        if (length < kReverseActivationHeaderSize || length > kReverseActivationMaxSize)
        {
            return kReverseActivationInvalid;
        }
        activation->remaining = length - kReverseActivationHeaderSize;
    }

    uint8_t scratch[256];
    while (activation->remaining != 0 && sbufGetLength(buf) != 0)
    {
        const size_t count = min(sizeof(scratch), min(sbufGetLength(buf), activation->remaining));
        sbufReadRangeToMemory(buf, scratch, count);
        activation->remaining -= (uint32_t) count;
    }
    return activation->remaining == 0 ? kReverseActivationComplete : kReverseActivationIncomplete;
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
    if (! activation->source_held)
    {
        activation->source_held = true;
        if (! activation->destination_paused)
            tunnelNextUpstreamPause(pair->t, pair->transport_line);
    }
}

static void replay(void *userdata)
{
    reverseclient_pair_t *pair        = userdata;
    tunnel_t             *t           = pair->t;
    line_t               *destination = pair->destination_line;
    line_t               *transport   = pair->transport_line;
    if (! tunnelDispatchAdmitCallback(destination, t) || (transport && ! tunnelDispatchAdmitCallback(transport, t)))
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
            (transport && ! tunnelDispatchCanStartBatch(transport)))
        {
            reverseclientScheduleWake(pair);
            break;
        }
        if (! transport && pair->destination_read_paused)
        {
            pair->destination_read_paused = false;
            tunnelNextUpstreamResume(t, destination);
            continue;
        }
        if (pair->pending_destination_pause)
        {
            pair->pending_destination_pause = false;
            if (! transport || ! tunnelCanSend(t, transport, true))
                continue;
            pair->destination_read_paused   = true;
            tunnelNextUpstreamPause(t, destination);
            continue;
        }
        if (tunnelPayloadPending(destination, true))
        {
            const bool waiting = tunnelAfterPayload(destination, true, &pair->delivery, replay, pair);
            discard    waiting; // Pair retirement and worker Stop own cancellation.
            break;
        }
        if (! activation->initial_payload && bufferqueueGetEntryCount(&activation->pending) == 0)
        {
            activation->dispatching = false;
            if (! transport)
                reverseclientClosePair(pair, kReverseClientCloseInternal);
            else if (activation->source_held && ! activation->destination_paused)
            {
                activation->source_held = false;
                tunnelNextUpstreamResume(t, transport);
            }
            break;
        }
        if (activation->destination_paused)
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

void reverseclientScheduleWake(reverseclient_pair_t *pair)
{
    // The pair is registered through cancellation or delivery. Stop
    // handles any refusal after the loop has closed normal admission.
    if (! wloopDeferPending(&pair->wake) && ! tunnelFeedbackPending(&pair->delivery))
        discard wloopDefer(getCurrentWorkerLoop(), &pair->wake, replay, pair);
}

static void startDestination(reverseclient_pair_t *pair, sbuf_t *buf)
{
    reverseclient_activation_t *activation  = &pair->activation;
    line_t                     *destination = pair->destination_line;
    tunnel_t                   *t           = pair->t;

    /* Keep the coalesced body ahead of input arriving during Init, Pause or replay. */
    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(pair->transport_line, buf);
    }
    else if (! bufferbudgetTryReserve(&activation->budget, buf, &activation->initial_reservation))
    {
        lineReuseBuffer(pair->transport_line, buf);
        reverseclientClosePair(pair, kReverseClientCloseFailed);
        return;
    }
    else
    {
        activation->initial_payload = buf;
    }

    activation->dispatching     = true;
    pair->destination_init_sent = true;
    const reverseclient_tstate_t *ts = tunnelGetState(t);
    tunnelSelectUpstreamInit(t, destination, ts->destination_entry);
    reverseclientScheduleWake(pair);
}

void reverseclientReceiveActivation(reverseclient_pair_t *pair, sbuf_t *buf)
{
    if (pair->activation.dispatching)
    {
        queueNestedPayload(pair, buf);
        return;
    }

    assert(pair->phase == kReverseClientPairConnecting || pair->phase == kReverseClientPairUnused);
    assert(pair->idle_handle != NULL);

    switch (consumeActivation(&pair->activation, buf))
    {
    case kReverseActivationIncomplete:
        lineReuseBuffer(pair->transport_line, buf);
        return;
    case kReverseActivationInvalid:
        LOGW("ReverseClient: closing reverse connection: invalid activation size "
             "(activation_bytes=%u, minimum_bytes=%u, protocol_limit_bytes=%u)",
             reverseActivationReadSize(pair->activation.header),
             (unsigned) kReverseActivationHeaderSize,
             (unsigned) kReverseActivationMaxSize);
        lineReuseBuffer(pair->transport_line, buf);
        reverseclientClosePair(pair, kReverseClientCloseInternal);
        return;
    case kReverseActivationComplete:
        reverseclientMarkActive(pair);
        startDestination(pair, buf);
        return;
    }
}
