#include "structure.h"

#include "TcpAdapterCommon/close_linger.h"

void tcpconnectorTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    tcpconnector_tstate_t *ts = tunnelGetState(t);
    const uint64_t max_discard = lineIsFallback(l) || lineHasPeerWriteShutdown(l) ? 0 : ts->linger_max_discard_bytes;
    tcpAdapterFinish(lineGetState(l, t), tcpAdapterShouldLingerOnClose(l, ts->linger_on_normal_close), max_discard);
}
