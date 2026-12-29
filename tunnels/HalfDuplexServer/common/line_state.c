#include "structure.h"

halfduplexserver_lstate_t *halfduplexserverCreateService(tunnel_t *owner, halfduplexserver_lstate_t *download)
{
    const wid_t wid  = lineGetWID(download->download_line);
    line_t     *main = lineCreateForTunnel(owner, wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(main), IP_PROTO_TCP);

    halfduplexserver_tstate_t *ts      = tunnelGetState(owner);
    halfduplexserver_worker_t *worker  = &ts->workers[wid];
    halfduplexserver_lstate_t *service = lineGetState(main, owner);

    *service = (halfduplexserver_lstate_t) {
        .state           = kHalfDuplexService,
        .ingress_tunnel  = owner,
        .main_line       = main,
        .download_line   = download->download_line,
        .download_tunnel = download->ingress_tunnel,
        .service_link    = &worker->services,
        .next_service    = worker->services,
        .startup_active  = true,
    };
    if (service->next_service != NULL)
        service->next_service->service_link = &service->next_service;
    worker->services = service;

    download->state     = kHalfDuplexDownloadPaired;
    download->main_line = main;
    return service;
}

void halfduplexserverLinestateDestroy(halfduplexserver_lstate_t *ls)
{
    if (ls->service_link != NULL)
    {
        *ls->service_link = ls->next_service;
        if (ls->next_service != NULL)
            ls->next_service->service_link = ls->service_link;
    }
    closeDrainEnd(&ls->close_drain);
    bufferqueueDestroy(&ls->detached);
    lineZeroState(ls, sizeof(*ls));
}
