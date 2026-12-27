#include "internal.h"

void vlessserverLinestateInitialize(vlessserver_lstate_t *ls, tunnel_t *t, line_t *l, vlessserver_line_kind_t kind)
{
    *ls = (vlessserver_lstate_t) {
        .tunnel      = t,
        .line        = l,
        .user_handle = userHandleEmpty(),
        .phase       = kVlessServerPhaseWaitInitial,
        .line_kind   = kind,
    };
    bufferreaderInit(&ls->reader, lineGetBufferPool(l), ls->header, sizeof(ls->header));
    bufferqueueInitEmpty(&ls->pending_up);
    buffer_budget_cost_t limits = {kVlessServerMaxPendingBytes, kVlessServerMaxPendingCharge};
    bufferbudgetInit(&ls->upstream_budget, limits);
}

void vlessserverLinestateDestroy(vlessserver_lstate_t *ls)
{
    tunnelCancelFeedback(&ls->input_ready);
    tunnelCancelFeedback(&ls->input_hold.release);
    tunnelCancelFeedback(&ls->remote_ready);
    if (wloopDeferPending(&ls->input_wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->input_wake);
    addresscontextReset(&ls->udp_target);
    bufferreaderDestroy(&ls->reader);
    bufferqueueDestroy(&ls->pending_up);
    fallbackReplayDestroy(&ls->fallback, lineGetBufferPool(ls->line));
    bufferbudgetAssertEmpty(&ls->upstream_budget);
    if (ls->auth_username != NULL)
    {
        memoryFree(ls->auth_username);
    }
    if (ls->auth_password != NULL)
    {
        memoryFree(ls->auth_password);
    }
    lineZeroState(ls, sizeof(*ls));
}
