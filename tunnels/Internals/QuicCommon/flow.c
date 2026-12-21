#include "runtime.h"

#include "loggers/network_logger.h"

void quicForwardApplicationFlow(quic_context_t *context, bool paused)
{
    const quic_tstate_t *state  = tunnelGetState(context->tunnel);
    LineTaskFnNoBuf      signal = paused ? state->output->application_pause : state->output->application_resume;
    signal(context->tunnel, context->application_line);
}

static bool needsApplicationPressure(quic_context_t *context)
{
    quic_tstate_t    *state = tunnelGetState(context->tunnel);
    ww_quic_storage_t storage;
    ww_quic_engine_storage(context->engine, &storage);
    buffer_budget_cost_t queued       = bufferbudgetGetUsage(&context->application_budget);
    size_t               bytes        = queued.bytes + storage.send_bytes;
    size_t               entries      = quicApplicationEntries(context) + storage.send_entries;
    size_t               charge       = queued.charge + storage.send_allocation;
    size_t               charge_limit = (size_t) state->max_bytes * 2;
    /* A small socket read can retain a large pool allocation. Apply pressure
     * to every hard admission dimension before the next read can exhaust it. */
    if (context->pressure)
        return bytes * 2 >= state->max_bytes || entries * 2 >= state->max_buffers || charge * 2 >= charge_limit;
    return bytes > (size_t) state->max_bytes * 3 / 4 || entries > (size_t) state->max_buffers * 3 / 4 ||
           charge > charge_limit * 3 / 4;
}

static void releaseApplicationPressure(void *userdata)
{
    quic_context_t *context = userdata;
    assert(context->attached && context->application_line != NULL && context->carrier_line != NULL);
    const quic_tstate_t *state = tunnelGetState(context->tunnel);
    if (atomicLoadRelaxed(&state->stopping) || needsApplicationPressure(context))
        return;
    context->pressure = false;
    if (! context->carrier_paused)
        quicForwardApplicationFlow(context, false);
}

void quicResumeApplication(quic_context_t *context)
{
    const quic_tstate_t *state   = tunnelGetState(context->tunnel);
    const bool           waiting = tunnelAfterLinkedPayload(context->application_line,
                                                  context->carrier_line,
                                                  state->client,
                                                  &context->release_pressure,
                                                  releaseApplicationPressure,
                                                  context);
    discard              waiting;
}

void quicUpdateApplicationPressure(quic_context_t *context)
{
    if (context->application_line == NULL || context->pressure == needsApplicationPressure(context))
        return;
    if (context->pressure)
    {
        /* An ACK can lower the ledger while a carrier Pause or additional
         * application data still awaits delivery. Keep the hold until both
         * lines settle. Shutdown and detachment cancel without resuming. */
        quicResumeApplication(context);
        return;
    }
    context->pressure = true;
    if (! context->carrier_paused)
        quicForwardApplicationFlow(context, true);
}

static bool quicDeliverEvent(quic_context_t *context)
{
    ww_quic_event_t event;
    if (! ww_quic_engine_peek(context->engine, &event))
    {
        return false;
    }
    if (event.type == WW_QUIC_EVENT_CLOSED)
    {
        quicFail(context, ww_quic_engine_error(context->engine));
        return true;
    }
    if (event.type == WW_QUIC_EVENT_PEER_FIN)
    {
        ww_quic_engine_consume(context->engine);
        quicPeerFinish(context);
        return true;
    }
    if (event.type == WW_QUIC_EVENT_READY)
    {
        ww_quic_engine_consume(context->engine);
        quic_tstate_t *state = tunnelGetState(context->tunnel);
        if (state->verbose)
        {
            LOGD("%s: authenticated QUIC connection and application stream ready",
                 state->client ? "QuicClient" : "QuicServer");
        }
        return true;
    }
    quic_tstate_t *state = tunnelGetState(context->tunnel);
    bool           wire  = event.type == WW_QUIC_EVENT_DATAGRAM;
    line_t        *line  = wire ? context->carrier_line : context->application_line;
    if (line == NULL || ! lineCanStartWork(line, context->tunnel))
    {
        /* Output toward a side that already finished has no reader. */
        ww_quic_engine_consume(context->engine);
        return true;
    }
    /* The event ring already owns this record. Keep it at the head until
     * the previous handoff and any resulting signals have settled. The
     * carrier timer continues to service QUICHE's own alarms. */
    const bool upstream = wire == state->client;
    if (tunnelDeliveryPending(line, upstream))
    {
        const bool waiting = tunnelAfterPayload(line, upstream, &context->output_ready, quicWake, context);
        discard    waiting;
        return false;
    }
    assert(event.length <= WW_QUIC_WRITE_CHUNK);
    /* Retire staging before allocating the onward buffer, so their heap
     * allocations never overlap at the output backlog's hard boundary. */
    uint8_t staged[WW_QUIC_WRITE_CHUNK];
    memoryCopy(staged, event.data, event.length);
    ww_quic_engine_consume(context->engine);
    ww_quic_storage_t storage;
    ww_quic_engine_storage(context->engine, &storage);
    size_t retained = (wire ? storage.wire_bytes : storage.plaintext_bytes) +
                      ((size_t) state->max_buffers + (wire ? 1 : 2)) * WW_QUIC_EVENT_DESCRIPTOR_CHARGE;
    uint32_t          length  = (uint32_t) event.length;
    uint16_t          padding = bufferpoolGetLargeBufferPadding(context->pool);
    buffer_pool_fit_t fit;
    const bool        representable = bufferpoolQueryBestFit(context->pool, length, padding, &fit);
    if (! representable || fit.allocation_charge + retained > (size_t) state->max_bytes * 2)
    {
        char reason[224];
        if (representable)
            snprintf(reason,
                     sizeof(reason),
                     "output allocation budget exceeded "
                     "(retained_charge_bytes=%zu, incoming_charge_bytes=%zu, allocation_limit_bytes=%zu)",
                     retained,
                     fit.allocation_charge,
                     (size_t) state->max_bytes * 2);
        else
            snprintf(reason,
                     sizeof(reason),
                     "output allocation geometry refused "
                     "(payload_bytes=%u, padding_bytes=%u)",
                     length,
                     (unsigned) padding);
        quicFail(context, reason);
        return true;
    }
    sbuf_t *buffer = bufferpoolGetBestFit(context->pool, length, padding);
    if (length > sbufGetWritableCapacity(buffer))
    {
        char reason[160];
        snprintf(reason,
                 sizeof(reason),
                 "output buffer capacity is insufficient "
                 "(payload_bytes=%u, writable_capacity_bytes=%zu)",
                 length,
                 sbufGetWritableCapacity(buffer));
        bufferpoolReuseBuffer(context->pool, buffer);
        quicFail(context, reason);
        return true;
    }
    memoryCopy(sbufGetMutablePtr(buffer), staged, length);
    sbufSetLength(buffer, length);
    LineTaskFnWithBuf deliver = wire ? state->output->wire_payload : state->output->application_payload;
    deliver(context->tunnel, line, buffer);
    return true;
}

static bool quicWriteApplication(quic_context_t *context)
{
    if (! ww_quic_engine_ready(context->engine))
    {
        return false;
    }
    if (context->active_application == NULL)
    {
        context->active_application =
            bufferqueuePopFrontReserved(&context->application, &context->application_reservation);
    }
    sbuf_t *buffer = context->active_application;
    if (buffer == NULL)
    {
        return false;
    }
    size_t length = sbufGetLength(buffer);
    if (length == 0)
    {
        quicReleaseActiveApplication(context);
        return true;
    }
    uint32_t          chunk = (uint32_t) min(length, (size_t) WW_QUIC_WRITE_CHUNK);
    quic_tstate_t    *state = tunnelGetState(context->tunnel);
    ww_quic_storage_t storage;
    ww_quic_engine_storage(context->engine, &storage);
    buffer_budget_cost_t pending = bufferbudgetGetUsage(&context->application_budget);
    /* The original allocation remains charged until its suffix is consumed. */
    if (storage.send_entries + quicApplicationEntries(context) + (length > chunk ? 1 : 0) > state->max_buffers ||
        storage.send_allocation + pending.charge + chunk > (size_t) state->max_bytes * 2)
    {
        if (storage.send_entries == 0)
        {
            char reason[192];
            snprintf(reason,
                     sizeof(reason),
                     "send ledger storage budget exceeded "
                     "(incoming_chunk_bytes=%u, split_entry_allowance=%u)",
                     chunk,
                     (unsigned) (length > chunk));
            quicFail(context, reason);
            return true;
        }
        return false;
    }
    if (! ww_quic_engine_write(context->engine, sbufGetRawPtr(buffer), chunk))
    {
        return ww_quic_engine_closed(context->engine);
    }
    sbufShiftRight(buffer, chunk);
    bufferbudgetReservationSetBytes(&context->application_reservation, sbufGetLength(buffer));
    if (sbufGetLength(buffer) == 0)
    {
        quicReleaseActiveApplication(context);
    }
    return true;
}

static bool quicDrainExpired(quic_context_t *context)
{
    if (context->draining && ! ww_quic_engine_closing(context->engine) &&
        ww_quic_now_us() >= context->drain_deadline_us)
    {
        const quic_tstate_t *state = tunnelGetState(context->tunnel);
        char                 reason[192];
        snprintf(reason,
                 sizeof(reason),
                 "data/FIN delivery unconfirmed at close-drain deadline "
                 "(overdue_ms=%" PRIu64 ", close-drain-timeout-ms=%u)",
                 (ww_quic_now_us() - context->drain_deadline_us) / 1000,
                 state->close_drain_timeout_ms);
        quicFail(context, reason);
        return true;
    }
    return false;
}

/* Return true when closing staged output after this pump's delivery loop. */
static bool quicAdvanceClose(quic_context_t *context)
{
    ww_quic_event_t pending;
    if (ww_quic_engine_closing(context->engine))
    {
        /* A connection-close packet can follow plaintext staged in the same
         * engine call. A fairness yield must not retire that reader early. */
        if (context->application_line != NULL && ! ww_quic_engine_peek(context->engine, &pending))
            quicPeerFinish(context);
        /* Protocol closing/draining has its own fixed, bounded deadline. */
        context->draining = false;
        return false;
    }
    if (! context->draining || quicDrainExpired(context))
        return false;
    bool staged = false;
    if (! context->fin_sent && context->active_application == NULL &&
        bufferqueueGetEntryCount(&context->application) == 0 && ww_quic_engine_ready(context->engine))
    {
        context->fin_sent = ww_quic_engine_finish(context->engine);
        staged            = context->fin_sent;
    }
    if (context->fin_sent && ww_quic_engine_finish_acked(context->engine) &&
        ww_quic_engine_peer_finished(context->engine) && ! ww_quic_engine_peek(context->engine, &pending))
    {
        context->draining = false;
        ww_quic_engine_begin_close(context->engine);
        staged = true;
    }
    return staged;
}

void quicPump(quic_context_t *context)
{
    assert(context->driving && context->attached);
    const quic_tstate_t *state = tunnelGetState(context->tunnel);
    if (state->workers[context->wid].quiescing)
        return;
    /* A timer or synchronous input can service the backlog before its queued turn. */
    if (wloopDeferPending(&context->pump_deferred))
        discard wloopDeferCancel(getWorkerLoop(context->wid), &context->pump_deferred);
    if (quicDrainExpired(context))
        return;
    if (! context->started)
    {
        context->started = true;
        ww_quic_engine_start(context->engine);
    }
    ww_quic_engine_tick(context->engine);
    unsigned work = 0;
    for (; work < kQuicPumpWork && context->attached; ++work)
    {
        if (quicDrainExpired(context))
            break;
        if (! tunnelFeedbackPending(&context->output_ready) && quicDeliverEvent(context))
        {
            continue;
        }
        /* A blocked event can precede CLOSED in the same FIFO. An expired
         * engine has no next alarm and cannot wait for the consumer. */
        if (ww_quic_engine_closed(context->engine))
        {
            quicFail(context, ww_quic_engine_error(context->engine));
            break;
        }
        if (tunnelFeedbackPending(&context->output_ready))
            break;
        if (quicFeedCarrierDatagram(context))
        {
            continue;
        }
        if (quicWriteApplication(context))
        {
            continue;
        }
        break;
    }
    if (! context->attached)
        return;
    quicUpdateApplicationPressure(context);
    const bool staged = quicAdvanceClose(context);
    if (context->attached)
        quicScheduleWakeups(context, work == kQuicPumpWork || staged);
}
