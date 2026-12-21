#include "internal.h"

void socks5clientLinestateInitialize(socks5client_lstate_t *ls, tunnel_t *t, line_t *l, socks5client_line_kind_t kind)
{
    if (kind != kSocks5ClientLineKindDirect)
    {
        linePreferOrdinaryReadBoth(l);
    }
    *ls = (socks5client_lstate_t) {.tunnel = t, .line = l, .phase = kSocks5ClientPhaseIdle, .kind = kind};
    bufferstreamInitEmpty(&ls->in_stream, lineGetBufferPool(l), 0);
    if (kind != kSocks5ClientLineKindUdpApplication)
        return;
    bufferqueueInitEmpty(&ls->pending_up);
    bufferbudgetInit(&ls->pending_budget,
                     (buffer_budget_cost_t) {kSocks5ClientMaxPendingUpBytes, kSocks5ClientMaxPendingCharge});
    bufferqueueAttachBudget(&ls->pending_up, &ls->pending_budget);
}

void socks5clientLinestateDestroy(socks5client_lstate_t *ls)
{
    if (ls->kind == kSocks5ClientLineKindDirect)
        tunnelCancelFeedback(&ls->startup.release);
    else if (ls->kind == kSocks5ClientLineKindUdpApplication)
    {
        tunnelCancelFeedback(&ls->relay_ready);
        if (wloopDeferPending(&ls->wake))
            discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->wake);
        bufferqueueDestroy(&ls->pending_up);
        bufferbudgetAssertEmpty(&ls->pending_budget);
    }
    addresscontextReset(&ls->target_addr);
    bufferstreamDestroy(&ls->in_stream);
    lineZeroState(ls, sizeof(*ls));
}
