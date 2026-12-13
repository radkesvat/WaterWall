#include "structure.h"

void reverseserverLinestateInitialize(reverseserver_lstate_t *ls, line_t *user_line, line_t *reverse_line)
{
    *ls = (reverseserver_lstate_t) {.user_line = user_line, .reverse_line = reverse_line, .phase = kReverseHalfOpening};
    bufferbudgetInit(
        &ls->pending_budget,
        (buffer_budget_cost_t) {.bytes = kReverseServerPendingBytes, .charge = kReverseServerPendingCharge});
    bufferqueueInitEmpty(&ls->pending);
    bufferqueueAttachBudget(&ls->pending, &ls->pending_budget);
}

void reverseserverLinestateDestroy(reverseserver_lstate_t *ls)
{
    closeDrainEnd(&ls->close_drain);
    if (ls->activation != NULL)
        lineReuseBuffer(ls->reverse_line, ls->activation);
    bufferqueueDestroy(&ls->pending);
    bufferbudgetAssertEmpty(&ls->pending_budget);

    lineZeroState(ls, sizeof(*ls));
}
