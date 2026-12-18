#include "structure.h"

#include "tunnel_frame_reader.h"

void keepaliveserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    keepaliveserver_lstate_t *ls = lineGetState(l, t);
    if (! tunnelBeginFrameInput(t, l, &ls->input, buf, keepaliveserverLinestateDestroy, "KeepAliveServer"))
        return;
    keepaliveserverConsumeUpstreamFrames(t, l);
}
