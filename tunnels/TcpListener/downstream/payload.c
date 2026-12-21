#include "structure.h"

void tcplistenerTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tcplistener_lstate_t *ls = lineGetState(l, t);
    tcplistenerApplyReadPreference(ls);
    const bool direct = wioCheckWriteComplete(ls->io) && sbufGetLength(buf) != 0;
    const int  result = wioTryWriteTcp(ls->io, buf);
    if (UNLIKELY(result < 0))
    {
        // A terminal write already retired this slot.
        if (result == kWioWriteOverflow)
            tcplistenerInitiateClose(t, l);
        return;
    }
    if (direct)
    {
        tcplistener_tstate_t *ts = tunnelGetState(t);
        localidletableKeepIdleItemForAtleast(
            tcplistenerGetLineIdleTable(ts, l), ls->idle_handle, ts->active_idle_timeout_ms);
    }
    if (tcpAdapterPauseWrite(ls->io, direct, tcplistenerOnWriteComplete))
        tunnelNextUpStreamPause(t, l);
}
