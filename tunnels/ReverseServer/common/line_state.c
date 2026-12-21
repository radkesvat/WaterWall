#include "structure.h"

reverseserver_lstate_t *reverseserverLinestateInitialize(tunnel_t *t, line_t *line, bool user)
{
    reverseserver_lstate_t *ls = lineGetState(line, t);
    *ls                        = (reverseserver_lstate_t) {.user_line    = user ? line : NULL,
                                                           .reverse_line = user ? NULL : line,
                                                           .line         = line,
                                                           .tunnel       = t,
                                                           .phase        = kReverseHalfOpening};
    bufferbudgetInit(
        &ls->pending_budget,
        (buffer_budget_cost_t) {.bytes = kReverseServerPendingBytes, .charge = kReverseServerPendingCharge});
    bufferqueueInitEmpty(&ls->pending);
    bufferqueueAttachBudget(&ls->pending, &ls->pending_budget);
    reverseserver_tstate_t *ts = tunnelGetState(t);
    ls->active_link            = &ts->workers[lineGetWID(line)].active;
    ls->next_active            = *ls->active_link;
    if (ls->next_active != NULL)
        ls->next_active->active_link = &ls->next_active;
    *ls->active_link = ls;
    return ls;
}

void reverseserverLinestateDestroy(reverseserver_lstate_t *ls)
{
    *ls->active_link = ls->next_active;
    if (ls->next_active)
        ls->next_active->active_link = ls->active_link;
    if (wloopDeferPending(&ls->wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->wake);
    tunnelCancelFeedback(&ls->delivery);
    closeDrainEnd(&ls->close_drain);
    if (ls->activation != NULL)
        lineReuseBuffer(ls->line, ls->activation);
    bufferqueueDestroy(&ls->pending);
    bufferbudgetAssertEmpty(&ls->pending_budget);
    lineZeroState(ls, sizeof(*ls));
}
