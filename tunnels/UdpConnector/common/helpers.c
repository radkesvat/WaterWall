#include "structure.h"

#include "loggers/network_logger.h"

local_idle_table_t *udpconnectorGetWorkerIdleTable(udpconnector_tstate_t *ts)
{
    assert(ts != NULL);
    assert(ts->worker_pools != NULL);

    const wid_t wid = getCurrentWorkerWID();
    assert(wid < getWorkersCount());

    udpconnector_worker_pool_t *pool = &ts->worker_pools[wid];
    if (pool->idle_table == NULL)
    {
        pool->idle_table = localIdleTableCreate(getWorkerLoop(wid));
    }

    return pool->idle_table;
}

local_idle_table_t *udpconnectorGetLineIdleTable(udpconnector_tstate_t *ts, line_t *l)
{
    assert(l != NULL);
    assert(lineIsOnCurrentWorker(l));
    discard l;
    return udpconnectorGetWorkerIdleTable(ts);
}

void udpconnectorOnIdleConnectionExpire(local_idle_item_t *idle_udp)
{
    udpconnector_lstate_t *ls = (udpconnector_lstate_t *) (idle_udp->userdata);
    assert(ls != NULL && ls->tunnel != NULL && ls->line != NULL);

    idle_udp->userdata = NULL;
    if (idle_udp->table == NULL)
        ls->idle_handle = NULL; /* Worker drain has already unlinked the item. */
    else
        LOGW("UdpConnector: expired 1 udp connection");
    udpconnectorLineDetach(ls->tunnel, ls->line, ls, true);
}

bool udpconnectorQueueWrite(udpconnector_lstate_t *ls, buffer_queue_t *queue, sbuf_t **buf)
{
    assert(queue->budget == &ls->write_budget);
    discard ls;
    return bufferqueueTryPushBack(queue, buf);
}

sbuf_t *udpconnectorPopWrite(udpconnector_lstate_t *ls, buffer_queue_t *queue)
{
    assert(queue->budget == &ls->write_budget);
    discard ls;
    return bufferqueuePopFront(queue);
}
