#include "structure.h"

void keepaliveserverConsumeUpstreamFrames(tunnel_t *t, line_t *l, input_t *input)
{
    keepaliveserver_lstate_t *ls = lineGetState(l, t);
    stream_input_t           *stream = inputStream(input);
    streamDiscardEmpty(stream);
    sbuf_t *body;
    uint8_t kind;
    while ((kind = keepaliveRead(t, l, &ls->reader, stream, &body)) != 0)
    {
        if (kind == kKeepAliveFrameKindNormal)
            tunnelNextUpstreamPayload(t, l, body);
        else if (kind == kKeepAliveFrameKindPing)
            keepaliveSendControl(t, l, kKeepAliveFrameKindPong, false);
    }
}
