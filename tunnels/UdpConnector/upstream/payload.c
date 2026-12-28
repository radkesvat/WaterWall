#include "structure.h"

input_result_t udpconnectorTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    udpconnector_lstate_t *ls = lineGetState(l, t);
    // Terminal loss can precede delivery of a previously admitted upload.
    if (ls->idle_handle == NULL || udpconnectorLineWorker(t, l)->quiescing)
    {
        inputDrop(input);
        return kInputReady;
    }

    udpconnector_target_t *target = ls->targets;
    if (ls->target_count > 1)
    {
        const uint64_t pick = udpconnectorDraw(ls->total_weight);
        while (pick >= target->cumulative_weight)
            ++target;
    }
    wio_t       *io      = udpconnectorSocket(ls, target->addr.sa.sa_family);
    const size_t bytes   = inputLength(input);
    const int    written = wioWriteDatagramChecked(io, inputTake(input), &target->addr, NULL);
    if (written == kWioWriteTerminal)
        return kInputReady; // The close callback may already have retired the slot.
    if (written >= 0 && (size_t) written == bytes)
    {
        target->used = true;
        localidletableKeepIdleItemForAtleast(ls->idle_handle->table, ls->idle_handle, kUdpKeepExpireTime);
    }
    return kInputReady;
}
