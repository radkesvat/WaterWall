#include "internal.h"

void socks5clientLinestateInitialize(socks5client_lstate_t *ls, tunnel_t *t, line_t *l, socks5client_line_kind_t kind)
{
    if (kind != kSocks5ClientLineKindDirect)
    {
        linePreferOrdinaryReadBoth(l);
    }
    *ls = (socks5client_lstate_t) {.tunnel = t, .line = l, .phase = kSocks5ClientPhaseIdle, .kind = kind};
    if (kind == kSocks5ClientLineKindDirect || kind == kSocks5ClientLineKindUdpControl)
        ls->in_stream = bufferstreamCreate(lineGetBufferPool(l), 0);
    else
        bufferstreamInitEmpty(&ls->in_stream, lineGetBufferPool(l), 0);
    bufferqueueInitEmpty(&ls->pending_up);
    bufferbudgetInit(&ls->pending_budget,
                     (buffer_budget_cost_t) {kSocks5ClientMaxPendingUpBytes, kSocks5ClientMaxPendingCharge});
    bufferqueueAttachBudget(&ls->pending_up, &ls->pending_budget);
}

void socks5clientLinestateDestroy(socks5client_lstate_t *ls)
{
    if (wloopDeferPending(&ls->wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->wake);
    addresscontextReset(&ls->target_addr);
    bufferstreamDestroy(&ls->in_stream);
    bufferqueueDestroy(&ls->pending_up);
    bufferbudgetAssertEmpty(&ls->pending_budget);
    lineZeroState(ls, sizeof(*ls));
}
