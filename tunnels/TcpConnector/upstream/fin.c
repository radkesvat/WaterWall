#include "structure.h"

#include "TcpAdapterCommon/close_linger.h"

#include "loggers/network_logger.h"

void tcpconnectorTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    tcpconnector_lstate_t *ls = lineGetState(l, t);
    tcpconnector_tstate_t *ts = tunnelGetState(t);

    local_idle_table_t *table     = tcpconnectorGetLineIdleTable(ts, l);
    local_idle_item_t  *idle_item = ls->idle_handle;
    ls->idle_handle               = NULL;
    bool removed                  = localidletableRemoveIdleItem(table, idle_item);
    if (! removed)
    {
        LOGF("TcpConnector: failed to remove idle item for FD:%x ", wioGetFD(ls->io));
        abortProgramNow(1);
    }
    tcpAdapterDetachAndFlush(ls->io, &ls->write_queue);

    const uint64_t max_discard_bytes =
        lineIsFallback(l) || lineHasPeerWriteShutdown(l) ? 0 : ts->linger_max_discard_bytes;
    if (! wioIsConnected(ls->io) || ! tcpAdapterShouldLingerOnClose(l, ts->linger_on_normal_close) ||
        ! tcpAdapterBeginCloseLinger(ls->io, table, max_discard_bytes))
        wioClose(ls->io);

    tcpconnectorLinestateDestroy(t, l);
}
