#include "structure.h"

#include "loggers/network_logger.h"

void halfduplexserverLinestateInitialize(halfduplexserver_lstate_t *ls)
{
    *ls =
        (halfduplexserver_lstate_t) {.state = kCsUnkown, .upload_line = NULL, .download_line = NULL, .main_line = NULL};
}

void halfduplexserverLinestateDestroy(halfduplexserver_lstate_t *ls)
{
    assert(ls->buffering == NULL);
    if (ls->service_link != NULL)
    {
        *ls->service_link = ls->next_service;
        if (ls->next_service != NULL)
            ls->next_service->service_link = ls->service_link;
    }
    if (wloopDeferPending(&ls->close_deferred))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->close_deferred);
    tunnelCancelFeedback(&ls->startup_feedback);
    closeDrainEnd(&ls->close_drain);
    sbuf_t *initial     = ls->startup_initial;
    ls->startup_initial = NULL;
    if (initial != NULL)
        bufferpoolReuseBuffer(ls->startup_pool, initial);
    bufferqueueDestroy(&ls->startup_pending);
    bufferbudgetAssertEmpty(&ls->startup_budget);
    lineZeroState(ls, sizeof(*ls));
}
