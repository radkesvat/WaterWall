#include "structure.h"

#include "loggers/network_logger.h"

local_idle_table_t *tcpconnectorTryEnsureLineIdleTable(tcpconnector_tstate_t *ts, line_t *l)
{
    assert(lineIsOnCurrentWorker(l));
    const wid_t wid = lineGetWID(l);

    local_idle_table_t *table = ts->idle_tables[wid];
    if (table == NULL)
    {
        table                = localIdleTableTryCreate(getWorkerLoop(wid));
        ts->idle_tables[wid] = table;
    }

    return table;
}

static void startConnected(void *context)
{
    tcpconnector_lstate_t *lstate      = context;
    wio_t                 *upstream_io = lstate->io;
    tunnel_t *t = lstate->tunnel;
    line_t   *l = lstate->line;
    if (! tunnelCanSend(t, l, false))
        return;
    wioSetCallBackRead(upstream_io, tcpAdapterOnRead);

    if (loggerCheckWriteLevel(getNetworkLogger(), LOG_LEVEL_DEBUG))
    {
        char localaddrstr[SOCKADDR_STRLEN] = {0};
        char peeraddrstr[SOCKADDR_STRLEN]  = {0};

        LOGD("TcpConnector: connection succeed FD:%x [%s] => [%s]",
             wioGetFD(upstream_io),
             SOCKADDR_STR(wioGetLocaladdr(upstream_io), localaddrstr),
             SOCKADDR_STR(wioGetPeerAddr(upstream_io), peeraddrstr));
    }

    if (! tcpAdapterStartRead(lstate))
        return;

    // WIO has started connecting writes. A short write never delays Est.
    tunnelPrevDownstreamEst(t, l);
}

void tcpconnectorOnOutBoundConnected(wio_t *upstream_io)
{
    tcpconnector_lstate_t *ls = weventGetUserdata(upstream_io);
    assert(ls != NULL && ls->io == upstream_io);
    discard tunnelRunRoot(ls->tunnel, ls->line, startConnected, ls);
}
