#include "structure.h"

void realityserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityserver_tstate_t *ts = tunnelGetState(t);
    realityserver_lstate_t *ls = lineGetState(l, t);

    if (ls->terminal_closing)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    /* The record that selected Visitor may still have a coalesced tail.
     * Append reentrant input behind it before taking the direct path. */
    if (ls->mode == kRealityServerModeVisitor && bufferstreamGetLength(&ls->read_stream) == 0)
    {
        tunnelUpStreamPayload(ts->destination_tunnel, l, buf);
        return;
    }

    realityserverProcessUpstream(t, l, buf);
}
