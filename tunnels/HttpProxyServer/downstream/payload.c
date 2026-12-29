#include "internal.h"

input_result_t httpproxyserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    return hpsReceive(lineGetState(l, t), kHpsDownstream, input);
}

bool hpsProcessResponse(hps_session_t *s)
{
    hps_direction_state_t *down = &s->directions[kHpsDownstream];

    char *block = NULL;
    int   n     = hpsReadHeader(s, kHpsDownstream, &block);
    if (! n)
        return false;
    if (n < 0)
    {
        hpsFail(s, 502);
        return true;
    }
    streamConsume(inputStream(tunnelInput(s->t, s->line, false)), (size_t) n);
    hps_header_t h;
    unsigned     error = hpsParseHeader(block, (size_t) n, true, s->head, &h);
    if (! error && h.status < 200 && ++s->informationals > kHpsInformationalLimit)
        error = 502;
    if (! error)
    {
        if (h.status >= 200)
        {
            s->response_header = false;
            down->body         = h.body;
            /* A final response also ends an unfinished request body. */
            hpsStopUpload(s);
        }
        if (! (s->http10 && h.status < 200) && ! hpsRewriteHeaderOutput(s, &h, kHpsDownstream))
            error = 503;
        if (! error && h.body.kind == kHpsBodyChunked && h.status >= 200)
        {
            hpsClearHeader(s, kHpsDownstream);
            hpsRetainTrailer(s, kHpsDownstream, &h, block, (size_t) n);
            block = NULL;
        }
    }
    memoryFree(block);
    if (error)
        hpsFail(s, 502);
    return true;
}
