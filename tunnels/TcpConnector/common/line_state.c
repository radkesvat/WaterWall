#include "structure.h"

#include "loggers/network_logger.h"

void tcpconnectorLinestateDestroy(tunnel_t *t, line_t *l)
{
    tcpconnector_lstate_t *ls = lineGetState(l, t);
    tunnelCancelFeedback(&ls->resume_feedback);
    tunnelCancelFeedback(&ls->backlog);
    if (ls->idle_handle)
    {
        LOGF("TcpConnector: idle item still exists for FD:%x ", wioGetFD(ls->io));
        abortProgramNow(1);
    }
    lineZeroState(ls, sizeof(*ls));
}
