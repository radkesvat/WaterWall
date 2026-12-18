#include "internal.h"
void httpproxyclientTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    hpc_tstate_t *ts = tunnelGetState(t);
    hpc_lstate_t *ls = lineGetState(l, t);
    *ls = (hpc_lstate_t) {.t = t, .line = l, .upload_remaining = ts->content_length, .progress_at = hpcNow(l)};
    for (unsigned d = 0; d < 2; ++d)
        bufferbudgetInit(&ls->budgets[d], (buffer_budget_cost_t) {kHpcDeliveryLimit, kHpcDeliveryLimit});
    bufferqueueInitEmpty(&ls->uploads);
    bufferqueueAttachBudget(&ls->uploads, &ls->budgets[0]);
    if (! hpcAllowed(t, l) || ! hpcBuildRequest(t, l))
    {
        hpcClose(t, l);
        return;
    }
    ls->carry = memoryAllocate((size_t) max(ts->max_header, kHpsTrailerLimit) + 1);
    if (! hpcStartTimer(t, l))
    {
        hpcClose(t, l);
        return;
    }
    tunnelNextUpStreamInit(t, l);
    if (! hpcAllowed(t, l))
        return;

    sbuf_t *request = ls->request;
    ls->request     = NULL;
    ls->connect_at = ls->progress_at = hpcNow(l);
    tunnelNextUpStreamPayload(t, l, request);
    hpcPressure(t, l);
}
