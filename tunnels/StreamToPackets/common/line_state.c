#include "structure.h"

#include "loggers/network_logger.h"

/*
 * Only stream lines carry StreamToPackets line state. The chain's persistent
 * worker packet lines are pure forwarding targets for this tunnel: they get no
 * parser, no registry identity, and no routing role.
 */
void streamtopacketsLinestateInitialize(streamtopackets_lstate_t *ls, buffer_pool_t *pool)
{
    *ls = (streamtopackets_lstate_t) {.read_stream       = bufferstreamCreate(pool, 0),
                                      .line_id           = 0,
                                      .source_generation = 0,
                                      .tracked           = false,
                                      .active            = false,
                                      .write_paused      = false};
    ipv4streamInputInit(&ls->read_input);
    bufferbudgetInit(&ls->writer.budget,
                     (buffer_budget_cost_t) {kStreamToPacketsWriteBytes, kStreamToPacketsWriteCharge});
    bufferqueueInitEmpty(&ls->writer.pending);
    bufferqueueAttachBudget(&ls->writer.pending, &ls->writer.budget);
}

void streamtopacketsLinestateDestroy(streamtopackets_lstate_t *ls)
{
    tunnelCancelFeedback(&ls->writer.writable);
    tunnelCancelFeedback(&ls->writer.pong);
    if (wloopDeferPending(&ls->writer.wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->writer.wake);
    bufferqueueDestroy(&ls->writer.pending);
    bufferbudgetAssertEmpty(&ls->writer.budget);
    lineDiscardPayloadRoute(ls->writer.route);
    ipv4streamInputDestroy(&ls->read_input);
    bufferstreamDestroy(&ls->read_stream);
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
