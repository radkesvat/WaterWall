#include "structure.h"

void *domainresolverGetUserLineState(domainresolver_tstate_t *ts, domainresolver_lstate_t *ls)
{
    if (ts->user_lstate_size == 0)
    {
        return NULL;
    }

    return ((uint8_t *) ls) + ts->user_lstate_offset;
}

void domainresolverLinestateInitialize(tunnel_t *t, domainresolver_lstate_t *ls)
{
    domainresolver_tstate_t *ts = tunnelGetState(t);

    *ls = (domainresolver_lstate_t) {
        .pending = bufferqueueCreate(kDomainResolverPendingQueueInitialCapacity),
        .phase   = kDomainResolverPhaseIdle,
    };

    bufferbudgetInit(&ls->pending_budget,
                     (buffer_budget_cost_t) {kDomainResolverMaxPendingBytes, kDomainResolverMaxPendingBytes});
    bufferqueueAttachBudget(&ls->pending, &ls->pending_budget);

    if (ts->user_lstate_size > 0)
    {
        memoryZeroAligned32(domainresolverGetUserLineState(ts, ls), ts->user_lstate_size);
    }
}

void domainresolverLinestateDestroy(tunnel_t *t, line_t *l)
{
    domainresolver_tstate_t *ts = tunnelGetState(t);
    domainresolver_lstate_t *ls = lineGetState(l, t);
    if (ls->replay != NULL)
    {
        discard wloopDeferCancel(getWorkerLoop(lineGetWID(l)), &ls->replay->wake);
        memoryFree(ls->replay);
        ls->replay = NULL;
    }

    if (ts->user_lstate_destroy != NULL && ts->user_lstate_size > 0)
    {
        ts->user_lstate_destroy(t, ts->prepare_owner, l, domainresolverGetUserLineState(ts, ls));
    }

    bufferqueueDestroy(&ls->pending);
    domainresolverDestroyPendingRoutes(ls);
    bufferbudgetAssertEmpty(&ls->pending_budget);
    memoryZeroAligned32(ls, t->lstate_size);
}
