#include "structure.h"

void connectionfisherclientTunnelDownStreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleChild);
    if (ls->main_line == NULL || ! lineCanStartWork(ls->main_line, t))
    {
        /* Losers can receive earlier admitted data. A detached winner
         * retains only the upload direction. */
        lineReuseBuffer(line, buf);
        return;
    }
    if (! ls->child_handshake_complete)
    {
        connectionfisherclientHandleChildHandshakePayload(t, line, buf);
        return;
    }
    tunnelPrevDownStreamPayload(t, ls->main_line, buf);
}
