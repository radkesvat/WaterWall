#include "structure.h"

void udpconnectorTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    udpconnector_lstate_t *ls = lineGetState(l, t);
    // Terminal loss can precede delivery of a previously admitted upload.
    if (ls->idle_handle == NULL || udpconnectorLineWorker(t, l)->quiescing)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    udpconnector_target_t *target = ls->targets;
    if (ls->target_count > 1)
    {
        const uint64_t pick = udpconnectorDraw(ls->total_weight);
        while (pick >= target->cumulative_weight)
            ++target;
    }
    wio_t       *io      = udpconnectorSocket(ls, target->addr.sa.sa_family);
    const size_t bytes   = sbufGetLength(buf);
    const int    written = wioWriteDatagramChecked(io, buf, &target->addr, NULL);
    if (written == kWioWriteTerminal)
        return; // The close callback may already have retired the slot.
    if (written >= 0 && (size_t) written == bytes)
    {
        target->used = true;
        localidletableKeepIdleItemForAtleast(ls->idle_handle->table, ls->idle_handle, kUdpKeepExpireTime);
    }
}
