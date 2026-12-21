#include "internal.h"
#include "loggers/network_logger.h"

void vmessclientLinestateInitialize(vmessclient_lstate_t *ls, line_t *l)
{
    *ls = (vmessclient_lstate_t) {.line = l, .phase = kVmessClientPhaseIdle};
    bufferqueueInitEmpty(&ls->pending_down);
    buffer_budget_cost_t limits = {kVmessClientMaxOrderBytes, kVmessClientMaxOrderCharge};
    bufferbudgetInit(&ls->upstream_budget, limits);
    bufferbudgetInit(&ls->downstream_budget, limits);
    vmessRecordReaderInit(&ls->record_reader, lineGetBufferPool(l), &ls->downstream_budget);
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
    tunnelCancelFeedback(&ls->input_ready);
    if (wloopDeferPending(&ls->input_wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->input_wake);
    if (wloopDeferPending(&ls->due_wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->due_wake);
    firstPayloadWindowCancel(&ls->first_payload);
    addresscontextReset(&ls->target_addr);
    vmessBodyDestroy(&ls->output_crypto);
    vmessBodyDestroy(&ls->input_crypto);
    if (ls->receive_head != NULL)
        lineReuseBuffer(ls->line, ls->receive_head);
    bufferbudgetReservationRelease(&ls->input_reservation);
    vmessRecordReaderDestroy(&ls->record_reader);
    bufferbudgetReleaseBytes(&ls->downstream_budget, ls->header_filled);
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

bool vmessclientAdmitInput(vmessclient_lstate_t *ls, sbuf_t **input, buffer_budget_reservation_t *transmit)
{
    buffer_budget_t *budget = transmit ? &ls->upstream_budget : &ls->downstream_budget;
    assert(! sbufIsSplice(*input));
    *input = compactInput(ls->line, *input);
    if (transmit ? bufferbudgetTryReserve(budget, *input, transmit) : bufferqueueTryPushBack(&ls->pending_down, input))
        return true;

    sbuf_t                    *buf             = *input;
    const buffer_budget_cost_t usage           = bufferbudgetGetUsage(budget);
    const buffer_budget_cost_t limits          = bufferbudgetGetLimits(budget);
    const size_t               incoming_bytes  = sbufGetLength(buf);
    const size_t               incoming_charge = sbufGetQueueCharge(buf);
    LOGW("VmessClient: closing connection: %s ordering queue refused: %s "
         "(retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%zu, retained_charge_bytes=%zu, "
         "incoming_charge_bytes=%zu, limit_charge_bytes=%zu)",
         transmit ? "upstream" : "downstream",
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
