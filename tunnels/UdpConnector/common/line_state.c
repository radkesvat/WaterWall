#include "structure.h"

#include "loggers/network_logger.h"
#include "net/tunnel_admission.h"

bool udpconnectorLinestateInitialize(udpconnector_lstate_t *ls, tunnel_t *t, line_t *line)
{
    *ls                           = (udpconnector_lstate_t) {.tunnel = t, .line = line};
    udpconnector_worker_t *worker = udpconnectorLineWorker(t, line);
    if (worker->quiescing)
        return false;

    if (worker->idle_table == NULL)
    {
        worker->idle_table = localIdleTableTryCreate(getWorkerLoop(lineGetWID(line)));
        if (worker->idle_table == NULL)
            return false;
    }

    ls->idle_handle = localidletableCreateItem(
        worker->idle_table, ++worker->next_line_idle_id, ls, udpconnectorOnIdleConnectionExpire, kUdpInitExpireTime);
    if (ls->idle_handle == NULL)
    {
        LOGE("UdpConnector: failed to register idle item for line");
        return false;
    }

    ls->next = worker->head;
    if (ls->next != NULL)
        ls->next->prev = ls;
    worker->head = ls;
    return true;
}

static void udpconnectorRemoveLineIdle(udpconnector_lstate_t *ls)
{
    local_idle_item_t *item = ls->idle_handle;
    ls->idle_handle         = NULL;
    item->userdata          = NULL;
    // A worker drain detaches the item before calling us.
    if (item->table != NULL && ! localidletableRemoveIdleItem(item->table, item))
    {
        LOGF("UdpConnector: failed to remove idle item for line");
        abortProgramNow(1);
    }
}

static void detachSocket(wio_t **slot)
{
    wio_t *io = *slot;
    if (io == NULL)
        return;
    *slot = NULL;
    weventSetUserData(io, NULL);
    wioSetCallBackRead(io, NULL);
    wioSetCallBackClose(io, NULL);
    wioClose(io);
}

static void detachResources(udpconnector_lstate_t *ls)
{
    // Only admitted items enter the worker list or acquire resources.
    if (ls->idle_handle == NULL)
        return;

    if (ls->prev != NULL)
        ls->prev->next = ls->next;
    else
        udpconnectorLineWorker(ls->tunnel, ls->line)->head = ls->next;
    if (ls->next != NULL)
        ls->next->prev = ls->prev;
    ls->prev = ls->next = NULL;

    udpconnectorRemoveLineIdle(ls);
    udpIngressDrop(&ls->ingress, ls->line, ls->tunnel);
    detachSocket(&ls->v4);
    detachSocket(&ls->v6);
    memoryFree(ls->targets);
    ls->targets = NULL;
}

void udpconnectorLinestateDestroy(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    discard reason;
    assert(lineIsOnCurrentWorker(line));
    udpconnector_lstate_t *ls = lineGetState(line, t);
    detachResources(ls);
    lineZeroState(ls, sizeof(*ls));
}

void udpconnectorRetire(udpconnector_lstate_t *ls)
{
    tunnel_t *t    = ls->tunnel;
    line_t   *line = ls->line;
    detachResources(ls);
    if (line->close_deadline_ms != 0 || linePayloadParked(line, true) || linePayloadParked(line, false))
        tunnelFailLine(t, line);
    else
        tunnelCloseFrom(t, line);
}

void udpconnectorOnIdleConnectionExpire(local_idle_item_t *idle)
{
    udpconnector_lstate_t *ls = idle->userdata;
    assert(ls && ls->idle_handle == idle);
    if (idle->table != NULL)
        LOGW("UdpConnector: expired 1 udp connection");
    udpconnectorRetire(ls);
}
