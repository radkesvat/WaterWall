#include "TcpAdapterCommon/close_linger.h"
#include "structure.h"

void tcplistenerTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    tcplistener_tstate_t *ts = tunnelGetState(t);
    const bool            linger =
        ! atomicLoadRelaxed(&ts->stopping) && tcpAdapterShouldLingerOnClose(l, ts->linger_on_normal_close);
    tcpAdapterFinish(lineGetState(l, t), linger, 0);
}
