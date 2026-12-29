#include "structure.h"

#include "loggers/network_logger.h"

static bool ptcReceiveCreditFailureLocked(ptc_lstate_t *ls, const char *reason)
{
    LOGE("PacketsToConnection: invalid TCP receive-credit state (%s); resetting the flow", reason);

    struct tcp_pcb *pcb = ls->tcp_pcb;
    ptcDetachTcpPcbLocked(ls);
    if (pcb != NULL)
    {
        tcp_abort(pcb);
    }

    ls->rx_uncredited   = 0;

    tunnelFailLine(ls->tunnel, ls->line);
    return false;
}

bool ptcReceiveCreditAccumulateLocked(ptc_lstate_t *ls, uint32_t amount)
{
    if (UNLIKELY(ls->kind != kPtcLineKindTcp || amount > UINT32_MAX - ls->rx_uncredited))
    {
        return ptcReceiveCreditFailureLocked(ls, "uncredited-byte overflow");
    }

    ls->rx_uncredited += amount;
    return true;
}

void ptcReceiveCreditRollbackLocked(ptc_lstate_t *ls, uint32_t amount)
{
    if (UNLIKELY(amount > ls->rx_uncredited))
    {
        discard ptcReceiveCreditFailureLocked(ls, "failed-delivery rollback underflow");
        return;
    }
    ls->rx_uncredited -= amount;
}

bool ptcReturnReceiveCreditLocked(ptc_lstate_t *ls, uint32_t amount)
{
    if (UNLIKELY(ls->kind != kPtcLineKindTcp || amount > ls->rx_uncredited))
    {
        return ptcReceiveCreditFailureLocked(ls, "credit return underflow");
    }

    /* A reset may detach the PCB before receive credit settles. Do not
     * return window credit to a dead peer. */
    if (ls->tcp_pcb != NULL && amount > 0)
    {
        tcp_recved32(ls->tcp_pcb, amount);
    }

    ls->rx_uncredited -= amount;
    return true;
}
