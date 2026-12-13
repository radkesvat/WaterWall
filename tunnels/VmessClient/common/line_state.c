#include "internal.h"
#include "loggers/network_logger.h"

void vmessclientLinestateInitialize(vmessclient_lstate_t *ls, line_t *l)
{
    *ls = (vmessclient_lstate_t) {.line = l, .phase = kVmessClientPhaseIdle};
    bufferqueueInitEmpty(&ls->pending_up);
    bufferqueueInitEmpty(&ls->pending_down);
    buffer_budget_cost_t limits = {kVmessClientMaxOrderBytes, kVmessClientMaxOrderCharge};
    bufferbudgetInit(&ls->upstream_budget, limits);
    bufferbudgetInit(&ls->downstream_budget, limits);
    vmessRecordReaderInit(&ls->record_reader, lineGetBufferPool(l), &ls->downstream_budget);
    bufferqueueAttachBudget(&ls->pending_up, &ls->upstream_budget);
    bufferqueueAttachBudget(&ls->pending_down, &ls->downstream_budget);
}

void vmessclientLinestateDestroy(vmessclient_lstate_t *ls)
{
    if (ls->stats_counted)
    {
        vmessclient_tstate_t *ts = tunnelGetState(ls->tunnel);
        atomicDecU64Relaxed(ls->kind == kVmessClientLineKindUdpCarrier ? &ts->stats.active_carriers
                                                                       : &ts->stats.active_applications);
    }
    firstPayloadWindowCancel(&ls->first_payload);
    addresscontextReset(&ls->target_addr);
    vmessBodyDestroy(&ls->output_crypto);
    vmessBodyDestroy(&ls->input_crypto);
    if (ls->transmit_head != NULL)
        lineReuseBuffer(ls->line, ls->transmit_head);
    if (ls->receive_head != NULL)
        lineReuseBuffer(ls->line, ls->receive_head);
    bufferbudgetReservationRelease(&ls->transmit_reservation);
    bufferbudgetReservationRelease(&ls->input_reservation);
    vmessRecordReaderDestroy(&ls->record_reader);
    bufferbudgetRelease(&ls->downstream_budget, (buffer_budget_cost_t) {.bytes = ls->header_filled});
    bufferqueueDestroy(&ls->pending_up);
    bufferqueueDestroy(&ls->pending_down);
    bufferbudgetAssertEmpty(&ls->upstream_budget);
    bufferbudgetAssertEmpty(&ls->downstream_budget);
    memorySecureZero(ls->response_key, sizeof(ls->response_key));
    memorySecureZero(ls->response_iv, sizeof(ls->response_iv));
    lineZeroState(ls, sizeof(*ls));
}

/* Retain the smallest ordinary pool tier when a short fragment arrived in a
 * much larger allocation. This is storage compaction, never a flow-control gate. */
static sbuf_t *compactInput(line_t *l, sbuf_t *buf)
{
    buffer_pool_t    *pool    = lineGetBufferPool(l);
    size_t            length  = sbufGetLength(buf);
    uint16_t          padding = bufferpoolGetLargeBufferPadding(pool);
    buffer_pool_fit_t fit;
    if (bufferpoolQueryBestFit(pool, length, padding, &fit) && fit.allocation_charge < sbufGetAllocationCharge(buf))
    {
        sbuf_t *compact = bufferpoolGetBestFit(pool, length, padding);
        memoryCopy(sbufGetMutablePtr(compact), sbufGetRawPtr(buf), length);
        sbufSetLength(compact, length);
        lineReuseBuffer(l, buf);
        return compact;
    }
    return buf;
}

bool vmessclientQueueInput(vmessclient_lstate_t *ls, buffer_queue_t *queue, sbuf_t *buf)
{
    assert(queue == &ls->pending_up || queue == &ls->pending_down);
    assert(! sbufIsSplice(buf));
    buf = compactInput(ls->line, buf);
    if (bufferqueueTryPushBack(queue, &buf))
        return true;

    const buffer_budget_cost_t usage           = bufferbudgetGetUsage(queue->budget);
    const buffer_budget_cost_t limits          = bufferbudgetGetLimits(queue->budget);
    const size_t               incoming_bytes  = sbufGetLength(buf);
    const size_t               incoming_charge = sbufGetQueueCharge(buf);
    LOGW("VmessClient: closing connection: %s ordering queue refused: %s "
         "(retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%zu, retained_charge_bytes=%zu, "
         "incoming_charge_bytes=%zu, limit_charge_bytes=%zu)",
         queue == &ls->pending_up ? "upstream" : "downstream",
         incoming_bytes > limits.bytes - usage.bytes      ? "byte budget exceeded"
         : incoming_charge > limits.charge - usage.charge ? "storage charge budget exceeded"
                                                          : "queue admission failed",
         usage.bytes,
         incoming_bytes,
         limits.bytes,
         usage.charge,
         incoming_charge,
         limits.charge);
    lineReuseBuffer(ls->line, buf);
    vmessclientSetReason(ls, kVmessClientReasonRetainedInput);
    vmessclientCloseLine(ls->tunnel, ls->line, kVmessClientCloseInternal);
    return false;
}

void vmessclientCountLine(vmessclient_lstate_t *ls)
{
    assert(! ls->stats_counted && ls->tunnel != NULL);
    vmessclient_tstate_t *ts = tunnelGetState(ls->tunnel);
    atomicIncU64Relaxed(ls->kind == kVmessClientLineKindUdpCarrier ? &ts->stats.active_carriers
                                                                   : &ts->stats.active_applications);
    ls->stats_counted = true;
}
