#include "structure.h"

#include "loggers/network_logger.h"

static void stopReading(wio_t *io)
{
    if (io != NULL)
    {
        wioSetCallBackRead(io, NULL);
        discard wioReadStop(io);
    }
}

void udpconnectorTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    udpconnector_tstate_t *ts     = tunnelGetState(t);
    udpconnector_worker_t *worker = &ts->workers[wid];
    worker->quiescing             = true;

    if (worker->idle_table != NULL)
        localidletableQuiesce(worker->idle_table);
    for (udpconnector_lstate_t *ls = worker->head; ls != NULL; ls = ls->next)
    {
        stopReading(ls->v4);
        stopReading(ls->v6);
    }
}

void udpconnectorTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    udpconnector_tstate_t *ts     = tunnelGetState(t);
    udpconnector_worker_t *worker = &ts->workers[wid];
    worker->quiescing             = true;
    if (worker->idle_table != NULL)
    {
        localidletableDrainItems(worker->idle_table);
        localidletableDestroy(worker->idle_table);
        worker->idle_table = NULL;
    }
    if (UNLIKELY(worker->head != NULL))
    {
        LOGF("UdpConnector: worker drain left active lines on worker %u", (unsigned int) wid);
        abortProgramNow(1);
    }
}
