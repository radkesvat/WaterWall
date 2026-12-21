#include "auth.h"
#include "internal.h"

void vmessserverLinestateInitialize(vmessserver_lstate_t *ls, tunnel_t *t, line_t *l, vmessserver_line_kind_t kind)
{
    *ls = (vmessserver_lstate_t) {
        .tunnel      = t,
        .line        = l,
        .user_handle = userHandleEmpty(),
        .phase       = kVmessServerPhaseWaitInitial,
        .line_kind   = kind,
    };
    bufferqueueInitEmpty(&ls->pending_up);
    bufferqueueInitEmpty(&ls->pending_down);
    buffer_budget_cost_t limits = {kVmessServerMaxPendingBytes, kVmessServerMaxPendingCharge};
    bufferbudgetInit(&ls->upstream_budget, limits);
    bufferbudgetInit(&ls->response_budget, limits);
    vmessRecordReaderInit(&ls->record_reader, lineGetBufferPool(l), &ls->upstream_budget);
    bufferqueueAttachBudget(&ls->pending_up, &ls->upstream_budget);
    bufferqueueAttachBudget(&ls->pending_down, &ls->response_budget);
    vmessserver_tstate_t *ts = tunnelGetState(t);
    if (kind == kVmessServerLineKindClient)
        atomicAddU64(&ts->stats.carriers, 1);
    else if (kind == kVmessServerLineKindUdpRemote)
        atomicAddU64(&ts->stats.backends, 1);
}

void vmessserverLinestateDestroy(vmessserver_lstate_t *ls)
{
    vmessserver_tstate_t *ts = tunnelGetState(ls->tunnel);
    /* The public backends counter keeps its UDP-destination meaning; a TCP
     * service is a lifetime boundary within the existing application count. */
    if (ls->line_kind == kVmessServerLineKindClient)
        atomicSubU64(&ts->stats.carriers, 1);
    else if (ls->line_kind == kVmessServerLineKindUdpRemote)
        atomicSubU64(&ts->stats.backends, 1);
    if (ls->crypto_ready)
        atomicSubU64(&ts->stats.applications, 1);
    assert(ls->tcp_service_line == NULL && ls->client_line == NULL && ! ls->client_line_ref_held);
    assert(ls->udp_destination_count == 0);
    tunnelCancelFeedback(&ls->branch_feedback);
    tunnelCancelFeedback(&ls->input_ready);
    if (wloopDeferPending(&ls->input_wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->input_wake);
    if (wloopDeferPending(&ls->response_wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->response_wake);
    if (wloopDeferPending(&ls->permission_wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->permission_wake);
    memoryFree(ls->udp_destinations);
    vmessserverAuthLineDetach(ls);
    vmessBodyDestroy(&ls->input_crypto);
    vmessBodyDestroy(&ls->output_crypto);
    bufferbudgetReservationRelease(&ls->input_reservation);
    vmessRecordReaderDestroy(&ls->record_reader);
    bufferbudgetReservationRelease(&ls->response_reservation);
    addresscontextReset(&ls->udp_target);
    if (ls->input_head != NULL)
        lineReuseBuffer(ls->line, ls->input_head);
    bufferqueueDestroy(&ls->pending_up);
    bufferqueueDestroy(&ls->pending_down);
    fallbackReplayDestroy(&ls->fallback, lineGetBufferPool(ls->line));
    bufferbudgetAssertEmpty(&ls->upstream_budget);
    bufferbudgetAssertEmpty(&ls->response_budget);
    if (ls->auth_username != NULL)
    {
        memoryFree(ls->auth_username);
    }
    if (ls->auth_password != NULL)
    {
        memoryFree(ls->auth_password);
    }
    memorySecureZero(&ls->request, sizeof(ls->request));
    memorySecureZero(ls->auth_key.cmd_key, sizeof(ls->auth_key.cmd_key));
    memorySecureZero(ls->auth_key.auth_key, sizeof(ls->auth_key.auth_key));
    lineZeroState(ls, sizeof(*ls));
}
