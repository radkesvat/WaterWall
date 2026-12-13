#include "runtime.h"

#include "loggers/network_logger.h"

void quicReleaseActiveApplication(quic_context_t *context)
{
    if (context->active_application != NULL)
    {
        bufferpoolReuseBuffer(context->pool, context->active_application);
        context->active_application = NULL;
        bufferbudgetReservationRelease(&context->application_reservation);
    }
}

bool quicFeedCarrierDatagram(quic_context_t *context)
{
    sbuf_t *buffer = bufferqueuePopFront(&context->input);
    if (buffer == NULL)
    {
        return false;
    }
    /* Each buffer contains one datagram. The engine stages output without
     * dispatching tunnel callbacks during the call. */
    const size_t length = sbufGetLength(buffer);
    if (length > 0 && length <= WW_QUIC_MAX_DATAGRAM)
    {
        ww_quic_engine_feed(context->engine, sbufGetRawPtr(buffer), length);
    }
    bufferpoolReuseBuffer(context->pool, buffer);
    return true;
}

/* Before the client is ready, reserve one byte, one entry and one byte of
 * allocation charge until the send ledger accounts for the opening marker. */
static unsigned quicPendingMarker(const quic_context_t *context, const ww_quic_storage_t *storage)
{
    const quic_tstate_t *state = tunnelGetState(context->tunnel);
    return state->client && storage->send_bytes == 0 && ! ww_quic_engine_ready(context->engine);
}

static bool quicAdmitApplication(quic_context_t *context, sbuf_t *buffer)
{
    quic_tstate_t    *state = tunnelGetState(context->tunnel);
    ww_quic_storage_t storage;
    ww_quic_engine_storage(context->engine, &storage);
    buffer_budget_cost_t used = bufferbudgetGetUsage(&context->application_budget);
    buffer_budget_cost_t cost;
    if (! bufferbudgetTryGetCost(buffer, &cost))
    {
        return false;
    }
    size_t marker  = quicPendingMarker(context, &storage);
    size_t entries = quicApplicationEntries(context);
    if (cost.bytes + used.bytes + storage.send_bytes + marker > state->max_bytes ||
        1 + entries + storage.send_entries + marker > state->max_buffers ||
        cost.charge + used.charge + storage.send_allocation + marker > (size_t) state->max_bytes * 2)
    {
        return false;
    }
    return bufferqueueTryPushBack(&context->application, &buffer);
}

/* A UDP read can retain a full 128 KiB allocation for one small datagram.
 * Retry only a charge refusal, keeping the original caller-owned on failure. */
static bool quicTryCompactCarrier(quic_context_t *context, sbuf_t *buffer)
{
    const buffer_budget_cost_t limits    = bufferbudgetGetLimits(&context->input_budget);
    const buffer_budget_cost_t used      = bufferbudgetGetUsage(&context->input_budget);
    const size_t               available = limits.charge - used.charge;
    buffer_budget_cost_t       cost;
    if (! bufferbudgetTryGetCost(buffer, &cost) || cost.bytes == 0 || cost.bytes > WW_QUIC_MAX_DATAGRAM ||
        cost.bytes > limits.bytes - used.bytes || cost.charge <= available)
        return false;

    const uint16_t    padding = bufferpoolGetLargeBufferPadding(context->pool);
    buffer_pool_fit_t fit;
    if (! bufferpoolQueryBestFit(context->pool, cost.bytes, padding, &fit) || fit.allocation_charge > available)
        return false;
    sbuf_t *compact = bufferpoolGetBestFit(context->pool, cost.bytes, padding);
    sbufAppendBytesInPlace(compact, sbufGetRawPtr(buffer), cost.bytes);
    if (! bufferqueueTryPushBack(&context->input, &compact))
    {
        bufferpoolReuseBuffer(context->pool, compact);
        return false;
    }
    bufferpoolReuseBuffer(context->pool, buffer);
    return true;
}

static void quicSubmit(tunnel_t *t, line_t *l, sbuf_t *buffer, quic_side_t side)
{
    quic_context_t *context = quicGetContext(t, l);
    assert(context != NULL);
    const bool application = side == kQuicApplication;
    assert(l == (application ? context->application_line : context->carrier_line));
    if (! context->attached)
    {
        bufferpoolReuseBuffer(context->pool, buffer);
        return;
    }
    bool           entered = quicEnter(context);
    quic_tstate_t *state   = tunnelGetState(t);
    bool           admitted;
    if (application)
    {
        admitted = quicAdmitApplication(context, buffer);
    }
    else
    {
        admitted = bufferqueueGetEntryCount(&context->input) < state->max_buffers &&
                   (bufferqueueTryPushBack(&context->input, &buffer) || quicTryCompactCarrier(context, buffer));
    }
    if (! admitted)
    {
        char              reason[256];
        size_t            charge;
        ww_quic_storage_t storage;
        ww_quic_engine_storage(context->engine, &storage);
        const unsigned marker = application ? quicPendingMarker(context, &storage) : 0;
        if (sbufTryGetQueueCharge(buffer, &charge))
            snprintf(reason,
                     sizeof(reason),
                     "%s backlog admission refused "
                     "(incoming_bytes=%zu, incoming_charge_bytes=%zu, incoming_entries=1, "
                     "opening_marker_bytes=%u, opening_marker_entries=%u)",
                     application ? "application" : "carrier",
                     sbufGetLength(buffer),
                     charge,
                     marker,
                     marker);
        else
            snprintf(reason,
                     sizeof(reason),
                     "%s input allocation charge is unrepresentable "
                     "(incoming_bytes=%zu)",
                     application ? "application" : "carrier",
                     sbufGetLength(buffer));
        bufferpoolReuseBuffer(context->pool, buffer);
        quicFail(context, reason);
    }
    else
    {
        ++context->work_generation;
        quicUpdateApplicationPressure(context);
        if (entered && context->attached)
        {
            quicPump(context);
        }
    }
    if (entered)
    {
        quicLeave(context);
    }
}

void quicSubmitApplication(tunnel_t *t, line_t *l, sbuf_t *buffer)
{
    quicSubmit(t, l, buffer, kQuicApplication);
}

void quicSubmitCarrier(tunnel_t *t, line_t *l, sbuf_t *buffer)
{
    quicSubmit(t, l, buffer, kQuicCarrier);
}
