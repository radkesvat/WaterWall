#include "structure.h"

#include "loggers/network_logger.h"

/*
 * Only stream lines carry StreamToPackets line state. The chain's persistent
 * worker packet lines are pure forwarding targets for this tunnel: they get no
 * parser, no registry identity, and no routing role.
 */
void streamtopacketsLinestateInitialize(streamtopackets_lstate_t *ls)
{
    *ls = (streamtopackets_lstate_t) {0};
    bufferbudgetInit(&ls->writer.budget,
                     (buffer_budget_cost_t) {kStreamToPacketsWriteBytes, kStreamToPacketsWriteCharge});
    bufferqueueInitEmpty(&ls->writer.pending);
    bufferqueueAttachBudget(&ls->writer.pending, &ls->writer.budget);
}

void streamtopacketsLinestateDestroy(streamtopackets_lstate_t *ls)
{
    if (wloopDeferPending(&ls->writer.wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->writer.wake);
    bufferqueueDestroy(&ls->writer.pending);
    bufferbudgetAssertEmpty(&ls->writer.budget);
    discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->read_input.wake);
    tunnelCancelDrain(&ls->read_input.drain);
    if (ls->read_input.ready)
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), ls->read_input.ready);
    if (ls->read_input.record)
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), ls->read_input.record);
    lineZeroState(ls, sizeof(*ls));
}

void streamtopacketsRetireLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                   reason;
    streamtopackets_lstate_t *ls = lineGetState(l, t);
    if (ls->tracked)
        streamtopacketsUnregisterLine(t, l);
    streamtopacketsLinestateDestroy(ls);
}
