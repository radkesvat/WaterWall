#include "structure.h"

#include "tunnel_frame_reader.h"

void keepaliveclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    if (! tunnelBeginFrameInput(t, l, &ls->input, buf, keepaliveclientLinestateDestroy, "KeepAliveClient"))
        return;
    keepaliveclientConsumeDownstreamFrames(t, l);
}
