#include "structure.h"

#include "loggers/network_logger.h"

bool connectionfisherclientLinestateInitializeMain(tunnel_t *t, line_t *line, uint32_t child_count)
{
    assert(child_count > 0);
    connectionfisherclient_lstate_t *ls     = lineGetState(line, t);
    connectionfisherclient_tstate_t *ts     = tunnelGetState(t);
    connectionfisherclient_worker_t *worker = &ts->workers[lineGetWID(line)];
    *ls                                     = (connectionfisherclient_lstate_t) {
                                            .role      = kConnectionFisherClientRoleMain,
                                            .owner     = t,
                                            .line      = line,
                                            .next_main = worker->mains,
                                            .link      = &worker->mains,
    };
    bufferqueueInitEmpty(&ls->pending_up);
    if (ls->next_main != NULL)
        ls->next_main->link = &ls->next_main;
    worker->mains = ls;

#if WW_COMPILE_FOR_32BIT
    if (UNLIKELY(child_count > SIZE_MAX / sizeof(*ls->child_lines)))
    {
        LOGW("ConnectionFisherClient: child line count is too large to represent");
        return false;
    }
#endif

    ls->child_lines = memoryAllocateZero(sizeof(*ls->child_lines) * (size_t) child_count);
    ls->child_count = child_count;
    return true;
}

void connectionfisherclientLinestateInitializeChild(tunnel_t *t, line_t *line, line_t *main_line, uint32_t slot)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    lineRef(main_line);
    *ls = (connectionfisherclient_lstate_t) {
        .role        = kConnectionFisherClientRoleChild,
        .owner       = t,
        .line        = line,
        .child_slot  = slot,
        .main_line   = main_line,
        .read_stream = bufferstreamCreate(lineGetBufferPool(line), 0),
    };
}

void connectionfisherclientUnregisterMain(connectionfisherclient_lstate_t *ls)
{
    assert(ls->link != NULL);
    *ls->link = ls->next_main;
    if (ls->next_main != NULL)
        ls->next_main->link = ls->link;
    ls->link      = NULL;
    ls->next_main = NULL;
    wtimerDeleteAndClear(&ls->selection_timer);
    discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->wake);
}

void connectionfisherclientLinestateDestroyMain(tunnel_t *t, line_t *line)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleMain && ls->link == NULL && ls->child_lines == NULL);
    bufferqueueDestroy(&ls->pending_up);
    lineZeroState(ls, sizeof(*ls));
}

void connectionfisherclientLinestateDestroyChild(tunnel_t *t, line_t *line)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleChild && ls->main_line == NULL);
    discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->wake);
    tunnelCancelFeedback(&ls->feedback);
    closeDrainEnd(&ls->close_drain);
    bufferqueueDestroy(&ls->pending_up);
    bufferstreamDestroy(&ls->read_stream);
    lineZeroState(ls, sizeof(*ls));
}
