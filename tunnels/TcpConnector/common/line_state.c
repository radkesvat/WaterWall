#include "structure.h"

#include "loggers/network_logger.h"

void tcpconnectorLinestateInitialize(tcpconnector_lstate_t *ls)
{
    ls->io          = NULL;
    ls->idle_handle = NULL;
    ls->read_paused = false;
    awqInit(&ls->write_queue, true);
}

void tcpconnectorLinestateDestroy(tunnel_t *t, line_t *l)
{
    tcpconnector_lstate_t *ls = lineGetState(l, t);
    tunnelCancelFeedback(&ls->resume_feedback);
    awqDestroy(&ls->write_queue);
    if (ls->idle_handle)
    {
        LOGF("TcpConnector: idle item still exists for FD:%x ", wioGetFD(ls->io));
        abortProgramNow(1);
    }
    lineZeroState(ls, sizeof(*ls));
}
