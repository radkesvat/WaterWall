#include "structure.h"

void tcpconnectorTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tcpconnector_lstate_t *ls = lineGetState(l, t);
    tcpconnectorApplyReadPreference(ls);
    const bool direct = wioIsConnected(ls->io) && wioCheckWriteComplete(ls->io) && sbufGetLength(buf) != 0;
    const int  result = wioTryWriteTcp(ls->io, buf);
    if (UNLIKELY(result < 0))
    {
        // A terminal write already retired this slot.
        if (result == kWioWriteOverflow)
            tcpconnectorInitiateClose(t, l);
        return;
    }
    if (direct)
    {
        tcpconnector_tstate_t *ts = tunnelGetState(t);
        localidletableKeepIdleItemForAtleast(tcpconnectorGetLineIdleTable(ts, l), ls->idle_handle, kReadWriteTimeoutMs);
    }
    if (tcpAdapterPauseWrite(ls->io, direct, tcpconnectorOnWriteComplete))
        tunnelPrevDownstreamPause(t, l);
}
