#include "policy.h"
#include "structure.h"

#include "loggers/network_logger.h"

void authenticationserverLinestateInitialize(authenticationserver_lstate_t *ls, buffer_pool_t *pool)
{
    *ls = (authenticationserver_lstate_t) {.read_stream    = bufferstreamCreate(pool, 0),
                                           .response_queue = bufferqueueCreate(kAuthenticationServerResponseQueueCap),
                                           .pool           = pool};
    bufferbudgetInit(&ls->response_budget,
                     (buffer_budget_cost_t) {.bytes  = kAuthenticationServerMaxResponseQueue,
                                             .charge = kAuthenticationServerMaxResponseCharge});
    bufferqueueAttachBudget(&ls->response_queue, &ls->response_budget);
}

void authenticationserverLinestateDestroy(authenticationserver_lstate_t *ls)
{
    tunnelCancelFeedback(&ls->response_delivery);
    if (wloopDeferPending(&ls->response_wake))
        discard wloopDeferCancel(getWorkerLoop(lineGetWID(ls->response_line)), &ls->response_wake);
    authenticationserverSessionDetach(ls);
    if (ls->reserved_charge)
        discard atomicSubU64(&ls->response_owner->response_charge, ls->reserved_charge);
    bufferstreamDestroy(&ls->read_stream);
    bufferqueueDestroy(&ls->response_queue);
    if (ls->active_response != NULL)
    {
        bufferpoolReuseBuffer(ls->pool, ls->active_response);
    }
    bufferbudgetReservationRelease(&ls->active_response_cost);
    bufferbudgetAssertEmpty(&ls->response_budget);
    lineZeroState(ls, sizeof(*ls));
}
