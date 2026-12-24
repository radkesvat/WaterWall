#include "structure.h"

#include "loggers/network_logger.h"

void tcplistenerLinestateInitialize(tcplistener_lstate_t *ls, wio_t *io, tunnel_t *t, line_t *l)
{
    *ls = (tcplistener_lstate_t) {.io = io, .tunnel = t, .line = l, .starting = true};
}

void tcplistenerLinestateDestroy(tunnel_t *t, line_t *l)
{
    tcplistener_lstate_t *ls = lineGetState(l, t);
    tunnelCancelFeedback(&ls->feedback);
    tunnelCancelFeedback(&ls->backlog);
    if (ls->idle_handle)
    {
        LOGF("TcpListener: idle item still exists for FD:%x ", wioGetFD(ls->io));
        abortProgramNow(1);
    }
    lineZeroState(ls, sizeof(*ls));
}
