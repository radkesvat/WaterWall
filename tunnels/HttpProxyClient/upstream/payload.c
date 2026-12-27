#include "internal.h"

void httpproxyclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *b)
{
    hpc_lstate_t *ls = lineGetState(l, t);
    hpc_tstate_t *ts = tunnelGetState(t);
    size_t        n  = sbufGetLength(b);
    assert(! ts->connect || ls->accepted);
    if (! hpcAllowed(t, l) || ! n)
    {
        lineReuseBuffer(l, b);
        return;
    }
    if (n > kHpcDeliveryLimit)
    {
        lineReuseBuffer(l, b);
        tunnelFailLine(t, l);
        return;
    }
    ls->progress_at = hpcNow(l);
    sbuf_t *suffix = NULL;
    if (! ts->connect)
    {
        if (ts->upload == kHpcBodyNone || (ts->upload == kHpcBodyFixed && n > ls->upload_remaining))
        {
            lineReuseBuffer(l, b);
            tunnelFailLine(t, l);
            return;
        }
        if (ts->upload == kHpcBodyFixed)
            ls->upload_remaining -= n;
        else
        {
            char prefix[kHpcRequiredPaddingLeft + 1];
            int  count = stringNPrintf(prefix, sizeof(prefix), "%x\r\n", (unsigned) n);
            assert(count > 0 && count <= kHpcRequiredPaddingLeft);
            if (sbufGetHeadroom(b) < (unsigned) count || tunnelGetNode(t)->required_padding_left < (unsigned) count)
            {
                lineReuseBuffer(l, b);
                tunnelFailLine(t, l);
                return;
            }
            suffix = hpcBuffer(l, 2);
            memoryCopy(sbufGetMutablePtr(suffix), "\r\n", 2);
            sbufSetLength(suffix, 2);
            sbufShiftLeft(b, count);
            memoryCopy(sbufGetMutablePtr(b), prefix, (size_t) count);
        }
    }
    tunnelNextUpstreamPayload(t, l, b);
    if (suffix)
        tunnelNextUpstreamPayload(t, l, suffix);
}
