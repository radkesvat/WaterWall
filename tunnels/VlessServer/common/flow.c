#include "internal.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

/* Consume the complete first reply on every path. Its header and body share one ordinary buffer. */
static sbuf_t *vlessserverPrependFirstResponse(line_t *l, sbuf_t *body)
{
    sbuf_t *out = body;
    if (! sbufIsSplice(body) && sbufGetHeadroom(body) >= kVlessResponseLen)
    {
        sbufShiftLeft(out, kVlessResponseLen);
    }
    else
    {
        buffer_pool_t *pool     = lineGetBufferPool(l);
        const size_t   body_len = sbufGetLength(body);
        const uint64_t total    = (uint64_t) kVlessResponseLen + body_len;
        out                     = bufferpoolTryGetBestFit(pool, total, bufferpoolGetLargeBufferPadding(pool));
        if (UNLIKELY(out == NULL))
        {
            lineReuseBuffer(l, body);
            return NULL;
        }
        sbufReadRangeToMemory(body, sbufGetMutablePtr(out) + kVlessResponseLen, body_len);
        sbufSetLength(out, total);
        lineReuseBuffer(l, body);
    }
    uint8_t *header = sbufGetMutablePtr(out);
    header[0]       = kVlessVersion;
    header[1]       = 0;
    return out;
}

void vlessserverForwardResponse(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);
    if (ls->response_sent)
    {
        tunnelPrevDownstreamPayload(t, l, buf);
        return;
    }

    const bool tcp = ls->phase == kVlessServerPhaseTcp;
    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    assert(t->node->required_padding_left >= kVlessResponseLen + (tcp ? 0 : kVlessUdpHeaderLen));
    buf = vlessserverPrependFirstResponse(l, buf);
    if (UNLIKELY(buf == NULL))
    {
        if (tcp)
            tunnelFailLine(t, l);
        else
            tunnelCloseFrom(t, l);
        return;
    }
    ls->response_sent = true;
    tunnelPrevDownstreamPayload(t, l, buf);
}

void vlessserverOnSelectedEstablished(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls)
{
    if (ls->line_kind == kVlessServerLineKindUdpRemote)
    {
        line_t *client = ls->client_line;
        if (client == NULL || ! tunnelDispatchAdmitCallback(client, t))
            return;
        vlessserver_lstate_t *client_ls = lineGetState(client, t);
        if (! client_ls->transport_est_sent)
        {
            client_ls->transport_est_sent = true;
            tunnelPrevDownstreamEst(t, client);
        }
        return;
    }

    tunnelPrevDownstreamEst(t, l);
}
