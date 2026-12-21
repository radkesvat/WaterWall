#include "structure.h"

void connectionfisherclientTunnelDownstreamPause(tunnel_t *t, line_t *line)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleChild);
    ls->pause_from_next = true;
    if (ls->child_handshake_complete && ls->main_line != NULL)
        connectionfisherclientPauseMain(t, ls->main_line);
}
