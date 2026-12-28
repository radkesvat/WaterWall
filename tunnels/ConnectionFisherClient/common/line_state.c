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

static void cleanupMain(tunnel_t *t, connectionfisherclient_lstate_t *ls, line_cleanup_reason_t reason)
{
    *ls->link = ls->next_main;
    if (ls->next_main != NULL)
        ls->next_main->link = ls->link;
    tunnelCancelDrain(&ls->selection_timeout);
    wtimerDeleteAndClear(&ls->selection_timer);

    /* Each child is held by its participant until the cleanup frame
     * returns. Remove every backlink before requesting any sibling close. */
    for (uint32_t i = 0; i < ls->child_count; ++i)
    {
        line_t *child = ls->child_lines[i];
        if (child == NULL)
            continue;
        connectionfisherclient_lstate_t *member = lineGetState(child, t);
        assert(member->main_line == ls->line);
        member->main_line = NULL;
        discard wloopDeferCancel(getCurrentWorkerLoop(), &member->wake);
        lineUnref(ls->line);
    }
    for (uint32_t i = 0; i < ls->child_count; ++i)
    {
        line_t *child = ls->child_lines[i];
        if (child == NULL)
            continue;
        if (reason == kLineCleanupAbort)
            tunnelFailLine(t, child);
        else
            tunnelCloseFrom(t, child);
    }
    memoryFree(ls->child_lines);
}

static void cleanupChild(tunnel_t *t, connectionfisherclient_lstate_t *ls, line_cleanup_reason_t reason)
{
    discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->wake);
    closeDrainEnd(&ls->close_drain);
    bufferstreamDestroy(&ls->read_stream);

    line_t *main = ls->main_line;
    if (main == NULL)
        return;
    connectionfisherclient_lstate_t *group = lineGetState(main, t);
    assert(group->child_lines[ls->child_slot] == ls->line && group->open_child_count > 0);
    group->child_lines[ls->child_slot] = NULL;
    ls->main_line                      = NULL;
    const bool winner                  = group->selected_child == ls->line;
    if (winner)
    {
        tunnelCancelNotify(t, main, false, kNotifyPressure);
        tunnelCancelNotify(t, main, true, kNotifyIdle | kNotifyTurn);
        group->selected_child = NULL;
    }
    if (--group->open_child_count == 0)
    {
        if ((reason == kLineCleanupAbort && winner) || bufferqueueGetEntryCount(&group->pending_up) != 0 ||
            tunnelReceiverPayloadPending(t, main, true) || tunnelFinishIsDeferred(t, main))
            tunnelFailLine(t, main);
        else
            tunnelCloseFrom(t, main);
    }
    lineUnref(main);
}

void connectionfisherclientCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    if (ls->role == kConnectionFisherClientRoleMain)
        cleanupMain(t, ls, reason);
    else if (ls->role == kConnectionFisherClientRoleChild)
        cleanupChild(t, ls, reason);
    bufferqueueDestroy(&ls->pending_up);
    lineZeroState(ls, sizeof(*ls));
}
