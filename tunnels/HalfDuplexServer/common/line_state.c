#include "structure.h"

#include "loggers/network_logger.h"

void halfduplexserverLinestateInitialize(halfduplexserver_lstate_t *ls)
{
    *ls =
        (halfduplexserver_lstate_t) {.state = kCsUnkown, .upload_line = NULL, .download_line = NULL, .main_line = NULL};
}

void halfduplexserverLinestateDestroy(halfduplexserver_lstate_t *ls)
{
    if (ls->service_link != NULL)
    {
        *ls->service_link = ls->next_service;
        if (ls->next_service != NULL)
            ls->next_service->service_link = ls->service_link;
    }
    if (wloopDeferPending(&ls->close_deferred))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->close_deferred);
    closeDrainEnd(&ls->close_drain);
    bufferqueueDestroy(&ls->detached);
    lineZeroState(ls, sizeof(*ls));
}
