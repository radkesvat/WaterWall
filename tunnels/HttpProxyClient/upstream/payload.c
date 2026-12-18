#include "internal.h"

void httpproxyclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *b)
{
    hpc_lstate_t *ls = lineGetState(l, t);
    hpc_tstate_t *ts = tunnelGetState(t);
    size_t        n  = sbufGetLength(b);
    if ((! ts->connect && ls->accepted && ls->body.kind == kHpsBodyDone) || ! hpcAllowed(t, l) || ! n)
    {
        lineReuseBuffer(l, b);
        return;
    }
    if (n > kHpcDeliveryLimit)
    {
        lineReuseBuffer(l, b);
        hpcClose(t, l);
        return;
    }
    ls->progress_at = hpcNow(l);
    if (ts->connect && (! ls->accepted || ls->up_busy || ls->replay_hold || bufferqueueGetEntryCount(&ls->uploads)))
    {
        if (! hpcQueueUpload(t, l, b))
            return;
        hpcPressure(t, l);
        discard hpcDrainUpload(t, l);
        return;
    }
    sbuf_t *suffix = NULL;
    if (! ts->connect)
    {
        if (ts->upload == kHpcBodyNone || (ts->upload == kHpcBodyFixed && n > ls->upload_remaining))
        {
            lineReuseBuffer(l, b);
            hpcClose(t, l);
            return;
        }
        if (ts->upload == kHpcBodyFixed)
            ls->upload_remaining -= n;
        else
        {
            char prefix[kHpcRequiredPaddingLeft + 1];
            int  count = stringNPrintf(prefix, sizeof(prefix), "%x\r\n", (unsigned) n);
            assert(count > 0 && count <= kHpcRequiredPaddingLeft);
            if (sbufGetHeadroom(b) < (unsigned) count)
            {
                lineReuseBuffer(l, b);
                hpcClose(t, l);
                return;
            }
            suffix = hpcBuffer(l, 2);
            memoryCopy(sbufGetMutablePtr(suffix), "\r\n", 2);
            sbufSetLength(suffix, 2);
            sbufShiftLeft(b, count);
            memoryCopy(sbufGetMutablePtr(b), prefix, (size_t) count);
        }
    }
    tunnelNextUpStreamPayload(t, l, b);
    if (suffix)
        tunnelNextUpStreamPayload(t, l, suffix);
}
