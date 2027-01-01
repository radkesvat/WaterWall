#include "internal.h"

input_result_t httpproxyserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    return hpsReceive(lineGetState(l, t), kHpsDownstream, input);
}

bool hpsProcessResponse(hps_session_t *s)
{
    hp_header_block_t *block;
    const int          n = hpsReadHeader(s, kHpsDownstream, &block);
    if (n <= 0)
        return n < 0;
    streamConsume(inputStream(tunnelInput(s->t, s->line, false)), (size_t) n);

    hps_header_t *h  = &block->parsed;
    bool          ok = hpsParseHeader(block->text, (size_t) n, true, s->head, h) == 0;
    if (ok && h->status < 200)
    {
        /* Informational responses leave the upload and its trailer rules intact. */
        ok = ++s->informationals <= kHpsInformationalLimit &&
             (s->http10 || hpsRewriteHeaderOutput(s, h, kHpsDownstream));
    }
    else if (ok)
    {
        hpsStopUpload(s);
        s->phase = kHpsResponse;
        ok       = hpsRewriteHeaderOutput(s, h, kHpsDownstream);
        if (ok)
            hpsBeginBody(s, h);
    }
    hpReleaseHeader(block, (size_t) n);
    if (! ok)
        hpsFail(s, 502);
    return true;
}
