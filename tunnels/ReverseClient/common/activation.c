#include "structure.h"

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
        reverseclientClosePair(pair, kReverseClientCloseInternal);
        return;
    }
    activation->reentry_bytes += (uint32_t) length;
    ++activation->reentry_deliveries;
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
        reverseclientClosePair(pair, kReverseClientCloseInternal);
        return;
    }
    else
    {
        activation->initial_payload = buf;
    }

    activation->dispatching     = true;
    pair->destination_init_sent = true;
    if (! lineCallWithRef(destination, tunnelPrevDownStreamInit, t))
    {
        return;
    }

    /* A newer transport signal during Init supersedes the earlier Pause. */
    if (pair->pending_destination_pause)
    {
        pair->pending_destination_pause = false;
        if (! lineCallWithRef(destination, tunnelPrevDownStreamPause, t))
        {
            return;
        }
    }

    if (activation->initial_payload != NULL)
    {
        buf                         = activation->initial_payload;
        activation->initial_payload = NULL;
        bufferbudgetReservationRelease(&activation->initial_reservation);
        if (! lineCallWithRefWithBuf(destination, tunnelPrevDownStreamPayload, t, buf))
        {
            return;
        }
    }
    while (bufferqueueGetEntryCount(&activation->pending) != 0)
    {
        buf = bufferqueuePopFront(&activation->pending);
        if (! lineCallWithRefWithBuf(destination, tunnelPrevDownStreamPayload, t, buf))
        {
            return;
        }
    }
    activation->dispatching = false;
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
