#include "structure.h"

void realityclientLinestateInitialize(realityclient_lstate_t *ls, buffer_pool_t *pool)
{
    *ls = (realityclient_lstate_t) {.phase = kRealityClientPhaseTlsHandshake};
    bufferstreamInitEmpty(&ls->read_stream, pool, kRealityClientMaxFramePrefixSize);
    bufferstreamInitEmpty(&ls->handoff_stream, pool, 0);
    bufferqueueInitEmpty(&ls->pending_up);
    bufferbudgetInit(&ls->pending_budget,
                     (buffer_budget_cost_t) {kRealityClientPendingBytes, kRealityClientPendingCharge});
    bufferqueueAttachBudget(&ls->pending_up, &ls->pending_budget);
}

void realityclientLinestateDestroy(realityclient_lstate_t *ls)
{
    if (wloopDeferPending(&ls->producer_wake))
        discard wloopDeferCancel(getWorkerLoop(lineGetWID(ls->line)), &ls->producer_wake);
    bufferstreamDestroy(&ls->read_stream);
    bufferstreamDestroy(&ls->handoff_stream);
    bufferqueueDestroy(&ls->pending_up);
    bufferbudgetAssertEmpty(&ls->pending_budget);
    lineZeroState(ls, sizeof(*ls));
}
