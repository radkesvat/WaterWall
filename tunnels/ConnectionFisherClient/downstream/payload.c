#include "structure.h"

void connectionfisherclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleChild);
    // A deferred main Finish can still need the handshake to drain its upload.
    line_t *main_line = ls->main_line;
    if (main_line != NULL && ls->child_handshake_complete)
        tunnelPrevDownstreamPayload(t, main_line, buf);
    else if (main_line != NULL && (lineCanStartWork(main_line, t) || tunnelFinishIsDeferred(t, main_line)))
        connectionfisherclientHandleChildHandshakePayload(t, line, buf);
    else
        lineReuseBuffer(line, buf);
}
